package transfer

import (
	"archive/zip"
	"context"
	"fmt"
	"io"
	"net/http"
	"path"
	"strings"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/files"
)

// FolderHTTP streams a folder as ZIP (GET /api/transfers/{token}/folder-download).
//
// The Python release built the archive in TRANSFER_TEMP_DIR and sent it
// afterwards. Here it is written to the response while the files are
// read, so no temporary file exists and nothing has to be cleaned up when
// a transfer ends early. The limits are the same: the tree is walked
// first, links, the member and depth limits and the declared size refuse
// the download before any byte is sent; the bytes read and the archive
// written stay within min(MAX_ZIP_DOWNLOAD_SIZE, QUOTA_TEMP_BYTES_PER_USER).
// No disk space is used, so the temp_bytes quota is not charged;
// the transfer quota of the user bounds how many archives run at once.
func (m *Manager) FolderHTTP(w http.ResponseWriter, req *http.Request) {
	r, p, req := m.started(w, req, Download, true)
	if r == nil {
		return
	}
	ctx := req.Context()
	b, release, err := m.o.Sources.Resolve(ctx, p, r.sourceID, files.CapRead|files.CapRecursive)
	m.conn(w).beforeWrite() // a slow resolve may have outlasted the edge's write deadline
	if err != nil {
		notFound(w)
		m.end(r, Failed, nil)
		return
	}
	defer release()
	src, entries, total, err := m.planArchive(ctx, b, r)
	m.conn(w).beforeWrite() // a long walk may have outlasted the edge's write deadline
	if err != nil {
		f := budgetLimit(endedBy(ctx, err, opFolder), err, LimitArchive, m.archiveLimit())
		m.auditOp(r, p, "folder_download", string(f.Code), 0)
		writeFailure(w, f)
		m.end(r, stateOf(f), &f)
		return
	}
	attachment(w, folderName(r.path)+".zip", "application/zip")
	w.WriteHeader(http.StatusOK)
	n, err := m.writeArchive(ctx, w, b, r, src, entries, total)
	m.closeDownload(ctx, r, p, "folder_download", n, err)
}

// archiveLimit bounds one archive: MAX_ZIP_DOWNLOAD_SIZE, and the
// per-user temp quota of the Python release, which built it on disk. The
// quota is a cap per archive only; it is not reserved.
func (m *Manager) archiveLimit() int64 {
	return min(m.o.Limits.MaxArchive, m.o.Limits.TempBytesPerUse)
}

// planArchive checks the folder and its tree. It returns the pinned
// folder (pin), the entries below it and their declared size.
func (m *Manager) planArchive(ctx context.Context, b files.Backend, r *record) (pin, []files.Entry, int64, error) {
	src, err := pinRoot(ctx, b, r.path)
	if err != nil {
		return pin{}, nil, 0, err
	}
	st, err := b.Stat(ctx, r.path, false)
	if err != nil {
		return pin{}, nil, 0, err
	}
	if !st.IsDir || st.IsSymlink {
		return pin{}, nil, 0, fault.New(fault.FileNotFound, "")
	}
	limit := m.archiveLimit()
	if limit < 1 {
		return pin{}, nil, 0, errLimit
	}
	bud := &budget{maxBytes: limit, maxMembers: m.o.Limits.MaxMembers, maxDepth: m.o.Limits.MaxDepth}
	entries, err := bud.tree(ctx, b, r.path)
	if err != nil {
		return pin{}, nil, 0, err
	}
	var total int64
	for _, e := range entries {
		if !e.IsDir {
			total += e.Size
		}
	}
	return src, entries, total, nil
}

// folderName is the top directory of the archive.
func folderName(p string) string {
	if b := path.Base(strings.TrimRight(p, "/")); b != "." && b != "/" && b != "" {
		return b
	}
	return "download"
}

// counter writes the archive to the response. The limit bounds the file
// bytes read (archiveFile), not the compressed output: headers and an
// incompressible file may make the archive slightly larger than its
// content.
type counter struct {
	w io.Writer
	c *conn
	n int64
}

func (c *counter) Write(p []byte) (int, error) {
	c.c.beforeWrite()
	k, err := c.w.Write(p)
	c.n += int64(k)
	if err != nil {
		return k, errClientGone
	}
	return k, nil
}

// writeArchive writes the archive (deflate, as the Python release did)
// and returns the bytes of file content it read.
func (m *Manager) writeArchive(ctx context.Context, w http.ResponseWriter, b files.Backend, r *record, src pin, entries []files.Entry, total int64) (int64, error) {
	limit := m.archiveLimit()
	out := &counter{w: w, c: m.conn(w)}
	zw := zip.NewWriter(out)
	pg := m.progress(r, total)
	defer pg.done()
	names := archiveNames(path.Clean(r.path), strings.ReplaceAll(folderName(r.path), `\`, "_"), entries)
	buf := make([]byte, m.o.ChunkSize)
	var read int64
	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			return read, err
		}
		name := names[e.Path]
		if e.IsDir {
			if _, err := zw.CreateHeader(&zip.FileHeader{Name: name + "/", Modified: e.ModTime}); err != nil {
				return read, err
			}
			continue
		}
		if err := src.check(ctx, path.Dir(e.Path)); err != nil {
			return read, err
		}
		n, err := m.archiveFile(ctx, zw, b, e, name, buf, limit-read, func(k int64) { pg.update(read+k, -1, "") })
		read += n
		if err != nil {
			return read, err
		}
	}
	return read, zw.Close()
}

// archiveNames maps each entry (parents first) to its name in the archive
// below top. A backslash is an ordinary character of a POSIX name, but a
// separator to some extractors, so it becomes "_". Should that give the
// name of a sibling, a number is added before the extension ("a_b (2).txt"),
// so no entry overwrites another when the archive is extracted.
func archiveNames(root, top string, entries []files.Entry) map[string]string {
	used := make(map[string]map[string]struct{})
	for _, e := range entries {
		if base := path.Base(e.Path); !strings.ContainsRune(base, '\\') {
			dir := path.Dir(e.Path)
			if used[dir] == nil {
				used[dir] = make(map[string]struct{})
			}
			used[dir][base] = struct{}{}
		}
	}
	names := map[string]string{root: top}
	for _, e := range entries {
		dir, base := path.Dir(e.Path), path.Base(e.Path)
		if strings.ContainsRune(base, '\\') {
			if used[dir] == nil {
				used[dir] = make(map[string]struct{})
			}
			base = freeName(strings.ReplaceAll(base, `\`, "_"), e.IsDir, used[dir])
			used[dir][base] = struct{}{}
		}
		names[e.Path] = names[dir] + "/" + base
	}
	return names
}

// freeName returns name, or name with " (n)" before its extension, that
// is not in used.
func freeName(name string, isDir bool, used map[string]struct{}) string {
	if _, taken := used[name]; !taken {
		return name
	}
	stem, ext := name, ""
	if !isDir {
		if x := path.Ext(name); x != name {
			stem, ext = strings.TrimSuffix(name, x), x
		}
	}
	for n := 2; ; n++ {
		c := fmt.Sprintf("%s (%d)%s", stem, n, ext)
		if _, taken := used[c]; !taken {
			return c
		}
	}
}

// archiveFile adds one file of at most room bytes. A file that ends before
// the size it had when it was opened has changed, unless the source still
// reports that size: some virtual files (/sys on Linux) never deliver it.
func (m *Manager) archiveFile(ctx context.Context, zw *zip.Writer, b files.Backend, e files.Entry, name string, buf []byte, room int64, progress func(int64)) (int64, error) {
	rd, err := b.Open(ctx, e.Path, files.Range{Length: -1})
	if err != nil {
		return 0, err
	}
	defer rd.Close()
	if rd.Entry().Size > room {
		return 0, errLimit
	}
	dst, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate, Modified: e.ModTime})
	if err != nil {
		return 0, err
	}
	src := &meter{r: io.LimitReader(rd, room+1), ctx: ctx, on: func(int64) {}}
	var n int64
	for {
		k, rerr := src.Read(buf)
		if k > 0 {
			n += int64(k)
			if n > room {
				return n, errLimit
			}
			if _, err := dst.Write(buf[:k]); err != nil {
				return n, err
			}
			progress(n)
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return n, rerr
		}
	}
	if opened := rd.Entry(); n < opened.Size {
		now, err := b.Stat(ctx, e.Path, false)
		if err != nil {
			return n, err
		}
		if now.Size != opened.Size || !now.ModTime.Equal(opened.ModTime) {
			return n, fault.New(fault.SourceChanged, "")
		}
	}
	return n, nil
}

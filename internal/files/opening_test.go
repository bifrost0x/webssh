package files_test

import (
	"bytes"
	"context"
	json "encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/files"
	"github.com/bifrost0x/webssh/internal/files/filestest"
	"github.com/bifrost0x/webssh/internal/principal"
	"github.com/bifrost0x/webssh/internal/realtime/protocol"
	"github.com/bifrost0x/webssh/internal/realtime/protocol/protocoltest"
)

// sharedBackend serves the files put with put without a copy per open, as
// a remote source streams them, and can report a size other than the
// real one. With gate set, the first read of every open waits until gate
// is closed and counts in reading.
type sharedBackend struct {
	*filestest.Backend
	data     map[string][]byte
	reported map[string]int64
	gate     chan struct{}
	reading  atomic.Int32
}

func newSharedBackend() *sharedBackend {
	return &sharedBackend{Backend: filestest.New(), data: map[string][]byte{}, reported: map[string]int64{}}
}

func (b *sharedBackend) put(p string, data []byte) {
	b.PutFile(p, nil)
	b.data[p] = data
}

type sharedReader struct {
	r    io.Reader
	e    files.Entry
	gate chan struct{}
	b    *sharedBackend
}

func (r *sharedReader) Read(p []byte) (int, error) {
	if r.gate != nil {
		r.b.reading.Add(1)
		<-r.gate
		r.gate = nil
	}
	return r.r.Read(p)
}

func (*sharedReader) Close() error         { return nil }
func (r *sharedReader) Entry() files.Entry { return r.e }

func (b *sharedBackend) Open(ctx context.Context, p string, r files.Range) (files.Reader, error) {
	data, ok := b.data[p]
	if !ok {
		return b.Backend.Open(ctx, p, r)
	}
	e, err := b.Stat(ctx, p, false)
	if err != nil {
		return nil, err
	}
	e.Size = int64(len(data))
	if n, ok := b.reported[p]; ok {
		e.Size = n
	}
	return &sharedReader{r: bytes.NewReader(data), e: e, gate: b.gate, b: b}, nil
}

// openingFixture is a service with a sharedBackend source for each user.
type openingFixture struct {
	svc     *files.Service
	b       *sharedBackend
	sources map[int64]string
	image   protocol.Route
	edit    protocol.Route
}

func newOpeningFixture(t *testing.T, o files.Options, users ...principal.Principal) *openingFixture {
	t.Helper()
	reg := files.NewRegistry(files.RegistryOptions{})
	o.Registry = reg
	f := &openingFixture{svc: files.New(o), b: newSharedBackend(), sources: map[int64]string{}}
	for _, u := range users {
		id, err := reg.Add(u, files.SourceSFTPQuick, files.Descriptor{Kind: files.KindSFTP, Label: "a@h", Endpoint: "h:22", Protocol: "SFTP", Ephemeral: true}, f.b)
		if err != nil {
			t.Fatal(err)
		}
		f.sources[u.UserID] = id
	}
	for _, r := range f.svc.Routes() {
		switch r.Type {
		case protocol.TypeFilesImage:
			f.image = r
		case protocol.TypeFilesEditOpen:
			f.edit = r
		}
	}
	return f
}

// open runs an image preview (image) or an editor open of p as u.
func (f *openingFixture) open(t *testing.T, u principal.Principal, image bool, p string) (jsonAnswer []byte, perr *protocol.Error) {
	peer := protocoltest.NewPeer(t, u)
	if image {
		return protocoltest.Call(context.Background(), f.image, peer,
			map[string]any{"source_id": f.sources[u.UserID], "request_id": "r1", "remote_path": p, "for_preview": true})
	}
	return protocoltest.Call(context.Background(), f.edit, peer,
		map[string]any{"source_id": f.sources[u.UserID], "request_id": "r1", "path": p})
}

func textOf(size int) []byte {
	return bytes.Repeat([]byte("0123456789abcde\n"), size/16)
}

// Many image previews or editor opens of one account at the same time
// hold at most the budget of both, not the whole file several times per
// request. The backend holds every read until all requests read or a
// short time has passed, so that the requests overlap however fast they
// run. Without the budget the heap of this test grows by 230 to 390 MiB
// for images and 400 to 530 MiB for the editor; with it, by 60 to
// 130 MiB.
func TestWholeFileReadsAreBoundedAcrossRequests(t *testing.T) {
	const fileSize = 2 << 20
	// A tight collection target makes the heap follow what is held rather
	// than the collector's headroom.
	defer debug.SetGCPercent(debug.SetGCPercent(20))
	for _, image := range []bool{true, false} {
		t.Run(fmt.Sprintf("image=%v", image), func(t *testing.T) {
			// An editor open holds more per request than an image.
			concurrent := 48
			if image {
				concurrent = 64
			}
			f := newOpeningFixture(t, files.Options{MaxEditorBytes: fileSize}, alice)
			f.b.put("/big.txt", textOf(fileSize-100))
			f.b.gate = make(chan struct{})
			// Parked answers of earlier runs are no longer counted.
			t.Cleanup(func() { f.svc.Revoke(principal.Revocation{UserID: alice.UserID}) })
			runtime.GC()
			var ms runtime.MemStats
			runtime.ReadMemStats(&ms)
			base := ms.HeapInuse
			var peak atomic.Uint64
			peak.Store(base)
			stop, sampled := make(chan struct{}), make(chan struct{})
			go func() {
				defer close(sampled)
				var ms runtime.MemStats
				for {
					runtime.ReadMemStats(&ms)
					if ms.HeapInuse > peak.Load() {
						peak.Store(ms.HeapInuse)
					}
					select {
					case <-stop:
						return
					case <-time.After(5 * time.Millisecond):
					}
				}
			}()
			start := make(chan struct{})
			var wg sync.WaitGroup
			var refused atomic.Int32
			for range concurrent {
				wg.Go(func() {
					<-start
					if _, perr := f.open(t, alice, image, "/big.txt"); perr != nil {
						if perr.Code != fault.Busy {
							t.Errorf("open: %+v", perr)
						}
						refused.Add(1)
					}
				})
			}
			close(start)
			// Every request that may read starts reading at once.
			for deadline := time.Now().Add(500 * time.Millisecond); f.b.reading.Load() < int32(concurrent) && time.Now().Before(deadline); {
				time.Sleep(5 * time.Millisecond)
			}
			close(f.b.gate)
			wg.Wait()
			close(stop)
			<-sampled
			grown := peak.Load() - base
			t.Logf("refused=%d heap in use grew by %d MiB", refused.Load(), grown>>20)
			if grown > 176<<20 {
				t.Fatalf("heap grew by %d MiB for %d whole-file reads of one account", grown>>20, concurrent)
			}
			if held := f.svc.OpeningsHeld(alice.UserID); held != 0 {
				t.Fatalf("%d bytes still reserved", held)
			}
		})
	}
}

// Normal use, a few files of the largest size opened at the same moment
// by one account or by several, waits at most for the others and is
// never refused.
func TestFewParallelOpensAreNotRefused(t *testing.T) {
	t.Parallel()
	const fileSize = 1 << 20
	users := []principal.Principal{alice, bob}
	for i := range 3 {
		users = append(users, principal.Principal{UserID: int64(10 + i), SessionID: fmt.Sprintf("s%d", i), Username: fmt.Sprintf("u%d", i)})
	}
	f := newOpeningFixture(t, files.Options{MaxEditorBytes: fileSize}, users...)
	f.b.put("/big.txt", textOf(fileSize-100))
	run := func(name string, who []principal.Principal) {
		for _, image := range []bool{true, false} {
			var wg sync.WaitGroup
			for _, u := range who {
				wg.Go(func() {
					if _, perr := f.open(t, u, image, "/big.txt"); perr != nil {
						t.Errorf("%s image=%v user %d: %+v", name, image, u.UserID, perr)
					}
				})
			}
			wg.Wait()
		}
	}
	run("one account", []principal.Principal{alice, alice, alice, alice, alice})
	run("five accounts", users)
	for _, u := range users {
		if held := f.svc.OpeningsHeld(u.UserID); held != 0 {
			t.Fatalf("user %d still holds %d bytes", u.UserID, held)
		}
	}
}

// A user whose share is taken waits and is then refused with the message
// of a full handoff budget; another user is not held up, and an editor
// save does not use the budget.
func TestOpeningShareIsPerUser(t *testing.T) {
	t.Parallel()
	f := newOpeningFixture(t, files.Options{}, alice, bob)
	f.svc.SetOpeningsWait(50 * time.Millisecond)
	f.b.PutFile("/a.txt", []byte("text\n"))
	release := f.svc.HoldOpenings(alice.UserID, f.svc.OpeningsShare())
	for _, image := range []bool{true, false} {
		_, perr := f.open(t, alice, image, "/a.txt")
		if perr == nil || perr.Code != fault.Busy || perr.Message != "Too many large files are being opened. Try again shortly." {
			t.Fatalf("image=%v with the share taken: %+v", image, perr)
		}
		if _, perr := f.open(t, bob, image, "/a.txt"); perr != nil {
			t.Fatalf("image=%v of another user: %+v", image, perr)
		}
	}
	ctx := context.Background()
	if _, err := f.svc.Save(ctx, files.Caller{P: alice, Peer: 1}, files.SaveRequest{
		SourceID: f.sources[alice.UserID], Path: "/a.txt", Content: "new\n", ExpectedRevision: files.Revision([]byte("text\n")),
	}); err != nil {
		t.Fatalf("save with the share taken: %v", err)
	}
	release()
	if _, perr := f.open(t, alice, false, "/a.txt"); perr != nil {
		t.Fatalf("after release: %+v", perr)
	}
}

// A source that delivers more than it reported is read only within a
// reservation for MAX_EDITOR_FILE_SIZE and still bounded by it.
func TestOpeningCoversMoreThanReported(t *testing.T) {
	t.Parallel()
	const limit = 1 << 20
	f := newOpeningFixture(t, files.Options{MaxEditorBytes: limit}, alice)
	f.svc.SetOpeningsWait(50 * time.Millisecond)
	full := textOf(limit)
	f.b.put("/grows.txt", full)
	f.b.reported["/grows.txt"] = 0
	f.b.put("/over.txt", append(textOf(limit), 'x'))
	f.b.reported["/over.txt"] = 10
	ctx := context.Background()
	c := files.Caller{P: alice, Peer: 1}
	doc, err := f.svc.OpenEdit(ctx, c, f.sources[alice.UserID], "/grows.txt")
	if err != nil || doc.Size != limit {
		t.Fatalf("open of a file larger than reported: size %d, %v", doc.Size, err)
	}
	if data, err := f.svc.Image(ctx, c, f.sources[alice.UserID], "/grows.txt"); err != nil || len(data) != limit {
		t.Fatalf("image of a file larger than reported: %d bytes, %v", len(data), err)
	}
	_, err = f.svc.OpenEdit(ctx, c, f.sources[alice.UserID], "/over.txt")
	wantCode(t, err, fault.FileTooLarge)
	// With room for the reported size only, reading on needs more.
	release := f.svc.HoldOpenings(alice.UserID, f.svc.OpeningsShare()-4*(64<<10))
	defer release()
	_, err = f.svc.Image(ctx, c, f.sources[alice.UserID], "/grows.txt")
	wantCode(t, err, fault.Busy)
	if held := f.svc.OpeningsHeld(alice.UserID); held != f.svc.OpeningsShare()-4*(64<<10) {
		t.Fatalf("held %d after the refusal", held)
	}
}

// Every way an image preview or an editor open can end gives its
// reservation back.
func TestOpeningReleasedOnEveryOutcome(t *testing.T) {
	t.Parallel()
	f := newOpeningFixture(t, files.Options{MaxEditorBytes: 64 << 10, HandoffInline: 1024, HandoffBudget: 2048}, alice)
	f.b.PutFile("/ok.txt", []byte("ok\n"))
	f.b.PutFile("/big.txt", textOf(32<<10))
	f.b.PutFile("/huge.txt", textOf(128<<10))
	f.b.PutFile("/bin", []byte{0, 1, 2, 0, 255})
	f.b.PutFile("/cr.txt", []byte("a\rb\n"))
	cases := []struct {
		path  string
		image bool
		code  fault.Code
	}{
		{"/ok.txt", false, ""},
		{"/ok.txt", true, ""},
		{"/missing", false, fault.FileNotFound},
		{"/missing", true, fault.FileNotFound},
		{"/huge.txt", false, fault.FileTooLarge},
		{"/huge.txt", true, fault.FileTooLarge},
		{"/bin", false, fault.FileBinary},
		{"/cr.txt", false, fault.FileBinary},
		{"/big.txt", false, fault.Busy}, // the handoff budget refuses to park
		{"/big.txt", true, fault.Busy},
	}
	for _, tc := range cases {
		_, perr := f.open(t, alice, tc.image, tc.path)
		var code fault.Code
		if perr != nil {
			code = perr.Code
		}
		if code != tc.code {
			t.Fatalf("%s image=%v: %+v, want %q", tc.path, tc.image, perr, tc.code)
		}
		if held := f.svc.OpeningsHeld(alice.UserID); held != 0 {
			t.Fatalf("%s image=%v: %d bytes still reserved", tc.path, tc.image, held)
		}
	}
}

// slowWriter is a response writer whose first Write waits for proceed.
type slowWriter struct {
	header  http.Header
	writing chan struct{}
	proceed chan struct{}
	body    bytes.Buffer
}

func (w *slowWriter) Header() http.Header { return w.header }
func (w *slowWriter) WriteHeader(int)     {}
func (w *slowWriter) Write(p []byte) (int, error) {
	close(w.writing)
	<-w.proceed
	return w.body.Write(p)
}

// slowFetch fetches a parked answer of u with a slowWriter; served is
// closed once the handler returned.
func slowFetch(f *openingFixture, u principal.Principal, token string) (w *slowWriter, served chan struct{}) {
	w = &slowWriter{header: http.Header{}, writing: make(chan struct{}), proceed: make(chan struct{})}
	served = make(chan struct{})
	go func() {
		defer close(served)
		req := httptest.NewRequestWithContext(principal.With(context.Background(), u), http.MethodGet, "/api/files/handoff/"+token, nil)
		req.SetPathValue("token", token)
		f.svc.HandoffHTTP(w, req)
	}()
	<-w.writing
	return w, served
}

// park opens p as u, as an image preview or for the editor, and returns
// the handoff token.
func park(t *testing.T, f *openingFixture, u principal.Principal, image bool, p string) (string, *protocol.Error) {
	t.Helper()
	raw, perr := f.open(t, u, image, p)
	if perr != nil {
		return "", perr
	}
	var out struct {
		Handoff string `json:"handoff"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || out.Handoff == "" {
		t.Fatalf("answer not parked: %v", err)
	}
	return out.Handoff, nil
}

// A handed-off answer stays in the handoff budget until it is written
// out, so slow fetches cannot hold answers outside every bound.
func TestHandoffCountedUntilWritten(t *testing.T) {
	t.Parallel()
	const fileSize = 30000
	// Room for one parked image answer (base64 plus JSON), not for two.
	f := newOpeningFixture(t, files.Options{HandoffInline: 4096, HandoffBudget: 60000}, alice)
	f.b.PutFile("/a.png", textOf(fileSize))
	token, perr := park(t, f, alice, true, "/a.png")
	if perr != nil {
		t.Fatal(perr)
	}
	w, served := slowFetch(f, alice, token)
	if _, perr := park(t, f, alice, true, "/a.png"); perr == nil || perr.Code != fault.Busy {
		t.Fatalf("parked beside an answer still being written: %+v", perr)
	}
	close(w.proceed)
	<-served
	var out protocol.FilesImageData
	if err := json.Unmarshal(w.body.Bytes(), &out); err != nil || out.Size != fileSize {
		t.Fatalf("handed out %d bytes: %v", w.body.Len(), err)
	}
	if _, perr := park(t, f, alice, true, "/a.png"); perr != nil {
		t.Fatalf("after the write: %+v", perr)
	}
}

// Answers being written out of one user take at most that user's share of
// the handoff budget: a user with many slow fetches is refused, another
// user is not.
func TestHandoffWritesStayInUserShare(t *testing.T) {
	t.Parallel()
	// Image answers of about 40 kB; the budget holds five, a user's share
	// two.
	f := newOpeningFixture(t, files.Options{HandoffInline: 4096, HandoffBudget: 200000}, alice, bob)
	f.b.PutFile("/a.png", textOf(30000))
	var writes []*slowWriter
	var served []chan struct{}
	defer func() {
		for i, w := range writes {
			close(w.proceed)
			<-served[i]
		}
	}()
	for range 6 {
		token, perr := park(t, f, alice, true, "/a.png")
		if perr != nil {
			if perr.Code != fault.Busy {
				t.Fatal(perr)
			}
			break
		}
		w, done := slowFetch(f, alice, token)
		writes, served = append(writes, w), append(served, done)
	}
	if len(writes) != 2 {
		t.Fatalf("%d answers of one user written at once, want 2", len(writes))
	}
	if _, perr := park(t, f, bob, true, "/a.png"); perr != nil {
		t.Fatalf("another user beside slow fetches: %+v", perr)
	}
}

// A few answers of the largest size being written out at once, as on a
// slow link, are not refused.
func TestHandoffWritesDoNotRefuseTheNextAnswer(t *testing.T) {
	t.Parallel()
	const fileSize = files.DefaultMaxEditorBytes
	f := newOpeningFixture(t, files.Options{}, alice)
	f.b.put("/photo.png", textOf(fileSize-100))
	for _, image := range []bool{true, false} {
		var writes []*slowWriter
		var served []chan struct{}
		for range 5 {
			token, perr := park(t, f, alice, image, "/photo.png")
			if perr != nil {
				t.Fatalf("image=%v with %d answers being written: %+v", image, len(writes), perr)
			}
			w, done := slowFetch(f, alice, token)
			writes, served = append(writes, w), append(served, done)
		}
		for i, w := range writes {
			close(w.proceed)
			<-served[i]
			if w.body.Len() < fileSize {
				t.Fatalf("image=%v answer %d: %d bytes", image, i, w.body.Len())
			}
		}
	}
}

// With a raised MAX_EDITOR_FILE_SIZE the handoff budget grows as well: a
// second editor answer of the largest size is parked while the first is
// still being written out, and other users are not held up.
func TestHandoffBudgetGrowsWithEditorLimit(t *testing.T) {
	t.Parallel()
	const limit = 20 << 20
	f := newOpeningFixture(t, files.Options{MaxEditorBytes: limit}, alice, bob)
	f.b.put("/big.txt", textOf(limit-100))
	token, perr := park(t, f, alice, false, "/big.txt")
	if perr != nil {
		t.Fatal(perr)
	}
	w, served := slowFetch(f, alice, token)
	defer func() {
		close(w.proceed)
		<-served
	}()
	if _, perr := park(t, f, alice, false, "/big.txt"); perr != nil {
		t.Fatalf("second open while the first is written out: %+v", perr)
	}
	for range 2 {
		if _, perr := park(t, f, bob, false, "/big.txt"); perr != nil {
			t.Fatalf("another user: %+v", perr)
		}
	}
}

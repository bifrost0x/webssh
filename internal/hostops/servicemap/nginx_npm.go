package servicemap

import "strings"

// npmRoot stands in for the main file of the Nginx Proxy Manager image,
// which includes the files the program writes below /data/nginx.
const npmRoot = `http {
include /data/nginx/custom/http_top.conf;
include /data/nginx/default_host/*.conf;
include /data/nginx/proxy_host/*.conf;
include /data/nginx/redirection_host/*.conf;
include /data/nginx/dead_host/*.conf;
include /data/nginx/temp/*.conf;
include /data/nginx/custom/http.conf;
}
include /data/nginx/custom/root.conf;`

// npmBuiltin are the files of the image a host file includes. Only
// proxy.conf forwards; the others set headers, caching and certificates.
var npmBuiltin = map[string]string{
	"conf.d/include/proxy.conf":                      "proxy_pass $forward_scheme://$server:$port$request_uri;",
	"conf.d/include/assets.conf":                     "",
	"conf.d/include/block-exploits.conf":             "",
	"conf.d/include/force-ssl.conf":                  "",
	"conf.d/include/ssl-ciphers.conf":                "",
	"conf.d/include/ssl-cache.conf":                  "",
	"conf.d/include/ssl-cache-stream.conf":           "",
	"conf.d/include/ip_ranges.conf":                  "",
	"conf.d/include/resolvers.conf":                  "",
	"conf.d/include/log-proxy.conf":                  "",
	"conf.d/include/log-stream.conf":                 "",
	"conf.d/include/letsencrypt-acme-challenge.conf": "",
	"/data/nginx/custom/http_top.conf":               "",
}

// readNPM reads the files Nginx Proxy Manager generated.
func readNPM(proxy string, s *section, work *budget) nginxResult {
	t := &nginxTree{files: fileMap(s.files), roots: s.roots, left: s.left, prefix: "/etc/nginx", builtin: npmBuiltin, work: work}
	const root = "/etc/nginx/nginx.conf"
	t.files[root] = npmRoot
	for name := range t.files {
		if strings.HasPrefix(name, "/data/nginx/stream/") && strings.HasSuffix(name, ".conf") {
			t.note("stream", name)
		}
	}
	// The custom files are optional.
	for _, name := range []string{"http.conf", "root.conf"} {
		if _, ok := t.files["/data/nginx/custom/"+name]; !ok {
			t.files["/data/nginx/custom/"+name] = ""
		}
	}
	for _, name := range []string{"server_proxy.conf", "server_redirect.conf", "server_dead.conf"} {
		if _, ok := t.files["/data/nginx/custom/"+name]; !ok {
			t.files["/data/nginx/custom/"+name] = ""
		}
	}
	return t.result(proxy, root, len(s.files))
}

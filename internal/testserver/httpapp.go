package testserver

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
)

type httpApp struct {
	httpsPort int
	httpPort  int
}

func (a httpApp) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch hostOnly(r.Host) {
	case "cross.test":
		http.Redirect(w, r, a.httpsURL("crossb.test", "/land"), http.StatusMovedPermanently)
	case "same.test":
		if r.URL.Path == "/b" {
			writeOK(w)
			return
		}
		http.Redirect(w, r, a.httpsURL("same.test", "/b"), http.StatusMovedPermanently)
	case "loop-http.test":
		http.Redirect(w, r, a.httpsURL("loop-http.test", "/"), http.StatusFound)
	case "down.test":
		http.Redirect(w, r, fmt.Sprintf("http://down.test:%d/plain", a.httpPort), http.StatusMovedPermanently)
	case "close.test":
		if r.URL.Path == "/next" {
			writeOK(w)
			return
		}
		w.Header().Set("Connection", "close")
		http.Redirect(w, r, a.httpsURL("close.test", "/next"), http.StatusFound)
	case "stall.test":
		<-r.Context().Done()
	case "midreset.test":
		resetResponse(w)
	case "hostile.test":
		w.Header().Set("Server", HostileServer)
		writeOK(w)
	case "canary.test":
		if r.URL.Path != "/next" {
			w.Header().Set("Set-Cookie", "session="+CookieCanary)
			http.Redirect(w, r, a.httpsURL("canary.test", "/next?token="+TokenCanary()), http.StatusFound)
			return
		}
		w.Header().Set("Set-Cookie", "session="+CookieCanary)
		w.Header().Set("X-Request-Id", TokenCanary())
		writeOK(w)
	case "s401.test":
		writeStatus(w, http.StatusUnauthorized)
	case "s403.test":
		writeStatus(w, http.StatusForbidden)
	case "s404.test":
		writeStatus(w, http.StatusNotFound)
	case "s429.test":
		w.Header().Set("Retry-After", "30")
		writeStatus(w, http.StatusTooManyRequests)
	case "s500.test":
		writeStatus(w, http.StatusInternalServerError)
	case "s502.test":
		writeStatus(w, http.StatusBadGateway)
	case "s503.test":
		w.Header().Set("Retry-After", "30")
		writeStatus(w, http.StatusServiceUnavailable)
	case "s504.test":
		writeStatus(w, http.StatusGatewayTimeout)
	default:
		writeOK(w)
	}
}

func (a httpApp) httpsURL(host, path string) string {
	return "https://" + net.JoinHostPort(host, strconv.Itoa(a.httpsPort)) + path
}

func (a httpApp) ServePlain(w http.ResponseWriter, _ *http.Request) {
	writeOK(w)
}

func writeOK(w http.ResponseWriter) {
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, "ok\n")
}

func writeStatus(w http.ResponseWriter, code int) {
	w.WriteHeader(code)
	_, _ = io.WriteString(w, "no\n")
}

func resetResponse(w http.ResponseWriter) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack", http.StatusInternalServerError)
		return
	}
	conn, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	_, _ = io.WriteString(buf, "HTTP/1.1 200 OK\r\nContent-Length: 64\r\n")
	_ = buf.Flush()
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetLinger(0)
	}
	_ = conn.Close()
}

func hostOnly(hostport string) string {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		return hostport
	}
	return host
}

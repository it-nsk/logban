// Exercises the isolated Nginx-to-WAF-to-FastCGI handoff.
package tests

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/fcgi"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"waf-script/internal/waf"
)

func TestNginxFastCGIHandoff(t *testing.T) {
	nginx, err := exec.LookPath("nginx")
	if err != nil {
		t.Skip("nginx is not installed")
	}
	dir := t.TempDir()
	wafSocket := filepath.Join(dir, "waf.sock")
	fcgiListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer fcgiListener.Close()
	go fcgi.Serve(fcgiListener, fcgiEcho{})
	wafListener, err := net.Listen("unix", wafSocket)
	if err != nil {
		t.Fatal(err)
	}
	defer wafListener.Close()
	go http.Serve(wafListener, waf.NewHandler([]netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}, nil, false, testIPPolicy, waf.BotPolicy{}))
	front, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	frontPort := front.Addr().(*net.TCPAddr).Port
	front.Close()
	config := fmt.Sprintf(`master_process off;
daemon off;
worker_processes 1;
pid %s;
error_log %s;
events { worker_connections 32; }
http {
  access_log off;
  client_body_temp_path %s;
  server { listen 127.0.0.1:%d;
    location / {
      set $waf_endpoint /check;
      proxy_pass http://unix:%s:$waf_endpoint$is_args$args;
      proxy_http_version 1.1;
      proxy_set_header Connection "";
      proxy_set_header X-WAF-Client-IP $remote_addr;
      proxy_set_header X-WAF-Path $uri;
      proxy_read_timeout 10s;
    }
    location @waf_php {
      fastcgi_param REQUEST_METHOD $request_method;
      fastcgi_param QUERY_STRING $query_string;
      fastcgi_param CONTENT_TYPE $content_type;
      fastcgi_param CONTENT_LENGTH $content_length;
      fastcgi_param REQUEST_URI $request_uri;
      fastcgi_param SERVER_PROTOCOL $server_protocol;
      fastcgi_pass 127.0.0.1:%d;
    }
  }
}`, filepath.Join(dir, "nginx.pid"), filepath.Join(dir, "nginx.log"), dir, frontPort, wafSocket, fcgiListener.Addr().(*net.TCPAddr).Port)
	conf := filepath.Join(dir, "nginx.conf")
	if err := os.WriteFile(conf, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"-e", filepath.Join(dir, "nginx.log"), "-p", dir + "/", "-c", conf}
	if out, err := exec.Command(nginx, append(args, "-t")...).CombinedOutput(); err != nil {
		t.Fatalf("nginx -t: %v\n%s", err, out)
	}
	cmd := exec.Command(nginx, args...)
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() })
	deadline := time.Now().Add(3 * time.Second)
	var conn net.Conn
	for time.Now().Before(deadline) {
		conn, err = net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", frontPort), 50*time.Millisecond)
		if err == nil {
			conn.Close()
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("nginx frontend did not start: %v", err)
	}
	client := &http.Client{Timeout: 3 * time.Second}
	request, _ := http.NewRequest(http.MethodPost, fmt.Sprintf("http://127.0.0.1:%d/original?x=1&y=two", frontPort), strings.NewReader("payload=abc"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("X-WAF-Client-IP", "not-an-ip")
	resp, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("POST status %d: %s", resp.StatusCode, body)
	}
	if got, want := string(body), "POST|x=1&y=two|payload=abc"; got != want {
		t.Fatalf("FastCGI received %q, want %q", got, want)
	}
	resp, err = client.Get(fmt.Sprintf("http://127.0.0.1:%d/stat", frontPort))
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "GET||" {
		t.Fatalf("public /stat reached diagnostics: status=%d body=%q", resp.StatusCode, body)
	}
}

type fcgiEcho struct{}

func (fcgiEcho) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	fmt.Fprintf(w, "%s|%s|%s", r.Method, r.URL.RawQuery, body)
}

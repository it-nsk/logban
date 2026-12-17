package main

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNginxSnippetPreviewAndWrite(t *testing.T) {
	root := t.TempDir()
	configFile := filepath.Join(root, "config.yaml")
	configData, err := os.ReadFile("../../config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	configData = []byte(strings.Replace(string(configData), "/var/lib/logban/db.sqlite", filepath.Join(root, "state.sqlite"), 1))
	if err := os.WriteFile(configFile, configData, 0600); err != nil {
		t.Fatal(err)
	}
	outputDir := filepath.Join(root, "snippets")
	args := []string{"nginx-snippet", "--config", configFile, "--site", "main", "--output", outputDir}
	var preview bytes.Buffer
	if err := executeCommand(context.Background(), args, slog.Default(), &preview); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(preview.String(), "===== "+filepath.Join(outputDir, "server-context.conf")+" =====") || !strings.Contains(preview.String(), "auth_request /__logban_check;") {
		t.Fatalf("preview missing generated Nginx configuration:\n%s", preview.String())
	}
	if _, err := os.Stat(outputDir); !os.IsNotExist(err) {
		t.Fatalf("preview created output directory: err=%v", err)
	}

	writeArgs := append(append([]string(nil), args...), "--write")
	var written bytes.Buffer
	if err := executeCommand(context.Background(), writeArgs, slog.Default(), &written); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(written.String(), "No active Nginx configuration was edited or reloaded") {
		t.Fatalf("write output does not state that active Nginx was left untouched: %s", written.String())
	}
	for _, name := range []string{"http-shared.conf", "http-site.conf", "server-context.conf", "proxy-location.conf", "fastcgi-location.conf", "README.txt"} {
		if _, err := os.Stat(filepath.Join(outputDir, name)); err != nil {
			t.Errorf("generated file %s: %v", name, err)
		}
	}
	if err := executeCommand(context.Background(), writeArgs, slog.Default(), &bytes.Buffer{}); err != nil {
		t.Fatalf("repeat write: %v", err)
	}
	if err := os.WriteFile(filepath.Join(outputDir, "http-shared.conf"), []byte("custom"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := executeCommand(context.Background(), writeArgs, slog.Default(), &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "differs") {
		t.Fatalf("modified file error = %v", err)
	}
}

func TestNginxSnippetReadsConfiguration(t *testing.T) {
	outputDir := filepath.Join(t.TempDir(), "snippets")
	var output bytes.Buffer
	err := executeCommand(context.Background(), []string{
		"nginx-snippet", "--config", "../../config.yaml", "--site", "main", "--output", outputDir,
	}, slog.Default(), &output)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"log_format logban_main_nginx_access_log1", "$logban_response_origin", "auth_request /__logban_check;"} {
		if !strings.Contains(output.String(), expected) {
			t.Errorf("YAML snippet output missing %q:\n%s", expected, output.String())
		}
	}
}

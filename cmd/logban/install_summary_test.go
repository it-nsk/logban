package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestInstallSummaryReadsYAML09Configuration(t *testing.T) {
	var output bytes.Buffer
	if err := installSummaryCommand([]string{"--config", "../../config.yaml"}, &output); err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"Protection mode: rule actions", "Log sources (1)", "nginx_access_log1 (file)", "CAPTCHA sites (1)", "main  [hosts: example.test", "Rules (1)", "site-soft"} {
		if !strings.Contains(output.String(), expected) {
			t.Errorf("install summary missing %q:\n%s", expected, output.String())
		}
	}
}

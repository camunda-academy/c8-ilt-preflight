//go:build windows

package launcher

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// A folder name such as "R&D" must not split the command cmd.exe runs: the
// probe has to run from its exact path, not partly relative to the current
// directory.
func TestInvokeProbesRunsBatchFromPathWithAmpersand(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "R&D", "layer2", "python")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	entry := filepath.Join(dir, "run.cmd")
	script := "@echo off\r\necho {\"runtime\":\"python\",\"trustStoreExercised\":\"\",\"target\":\"a\",\"verdict\":\"PASS\",\"errorClass\":\"OK\",\"detail\":\"ran\"}\r\n"
	if err := os.WriteFile(entry, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	frags := invokeProbes(context.Background(), "python", entry, ProbeConfig{Mode: "network"}, nil)
	if len(frags) != 1 || frags[0].Verdict != "PASS" || frags[0].Detail != "ran" {
		t.Fatalf("probe did not run from its own path: %+v", frags)
	}
}

func TestInvokeProbesRefusesBatchPathWithPercent(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "100%", "python")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	entry := filepath.Join(dir, "run.cmd")
	if err := os.WriteFile(entry, []byte("@echo off\r\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	frags := invokeProbes(context.Background(), "python", entry, ProbeConfig{Mode: "network"}, nil)
	if len(frags) != 1 || frags[0].ErrorClass != "CONFIG_ERROR" {
		t.Fatalf("want a CONFIG_ERROR refusal, got %+v", frags)
	}
}

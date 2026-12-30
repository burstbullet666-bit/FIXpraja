package execrunner

import (
	"reflect"
	"testing"
)

func TestSplitShellArgs(t *testing.T) {
	got := SplitShellArgs(`-sV --script "http-title,vuln" -H 'X-Test: a b' --fast`)
	want := []string{"-sV", "--script", "http-title,vuln", "-H", "X-Test: a b", "--fast"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v, want %#v", got, want)
	}
}

func TestExecuteArgsNoShellExpansion(t *testing.T) {
	r := New("/tmp")
	// Verify $(id) is passed literally, not executed by a shell
	res := r.ExecuteArgs("printf", []string{"%s", "$(id)"}, 5)
	if !res.Success || res.Stdout != "$(id)" {
		t.Fatalf("unexpected shell expansion or failure: %+v", res)
	}
}

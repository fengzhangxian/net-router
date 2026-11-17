package app

import (
	"testing"

	"gopkg.in/yaml.v3"
)

func TestProfileOverrideCanModifyAddAndDelete(t *testing.T) {
	base := []byte("name: old\nremove: value\nnested: {a: 1, b: 2}\nlist: [1, 2]\n")
	var document yaml.Node
	if err := yaml.Unmarshal(base, &document); err != nil {
		t.Fatal(err)
	}
	patch := []byte("name: new\nremove: null\nnested: {b: null, c: 3}\nlist: [9]\n")
	if err := applyYAMLOverrides(document.Content[0], patch); err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := document.Content[0].Decode(&got); err != nil {
		t.Fatal(err)
	}
	nested := got["nested"].(map[string]any)
	if got["name"] != "new" || got["remove"] != nil || nested["a"] != 1 || nested["b"] != nil || nested["c"] != 3 {
		t.Fatalf("override result = %#v", got)
	}
	list := got["list"].([]any)
	if len(list) != 1 || list[0] != 9 {
		t.Fatalf("list override = %#v", list)
	}
}

func TestProgramProxyRuleFallsBackWhenGroupMissing(t *testing.T) {
	options := profileOptions()
	options.Programs = []ProgramRule{{
		Process: "Client.exe", Mode: "proxy", ProxyGroup: "PROXY", Enabled: true,
	}}
	out, _, err := TransformProfile([]byte(sampleProfile), options)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	_ = yaml.Unmarshal(out, &document)
	if !containsString(stringSlice(document["rules"]), "PROCESS-NAME,Client.exe,PROXY") {
		t.Fatal("program proxy rule missing")
	}
	// A subscription that renames or removes the group must not fail the whole
	// profile; the rule falls back to an existing group and reports why.
	options.Programs[0].ProxyGroup = "missing"
	out, summary, err := TransformProfile([]byte(sampleProfile), options)
	if err != nil {
		t.Fatal(err)
	}
	document = map[string]any{}
	if err = yaml.Unmarshal(out, &document); err != nil {
		t.Fatal(err)
	}
	if !containsString(stringSlice(document["rules"]), "PROCESS-NAME,Client.exe,PROXY") {
		t.Fatalf("fallback rule missing: %v", document["rules"])
	}
	if len(summary.Warnings) == 0 {
		t.Fatal("missing proxy group should produce a warning")
	}
}

package main

import (
	"strings"
	"testing"
)

func TestCollectLinks(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		file     string
		fromFile bool
		want     []string
		wantErr  string
	}{
		{name: "none"},
		{name: "empty arg", args: []string{"", "  "}},
		{name: "one", args: []string{" a#v2.x "}, want: []string{"a#v2.x"}},
		{name: "several in order", args: []string{"a", "b", "c"}, want: []string{"a", "b", "c"}},
		{name: "newline in arg", args: []string{"a\nb"}, wantErr: "-link 1: one link per -link; use -link several times or -link-file with one link per line"},
		{name: "extra text", args: []string{"a", "b trailing"}, wantErr: "-link 2: one link per -link"},
		{name: "file lines", file: "# note\n\na\r\n  b  \n#c\n", fromFile: true, want: []string{"a", "b"}},
		{name: "file with BOM", file: "\ufeffa#v2.x\nb\n", fromFile: true, want: []string{"a#v2.x", "b"}},
		{name: "BOM before a comment", file: "\ufeff# note\na\n", fromFile: true, want: []string{"a"}},
		{name: "empty file", file: "\n\n", fromFile: true},
		{name: "file extra text", file: "a\nb c\n", fromFile: true, wantErr: "-link-file line 2: one link per line"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			items, err := collectLinks(tt.args, tt.file, tt.fromFile)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want %q", err, tt.wantErr)
				}
				if strings.Contains(err.Error(), "trailing") {
					t.Fatalf("error repeats link text: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(items) != len(tt.want) {
				t.Fatalf("got %v, want %v", items, tt.want)
			}
			for i, w := range tt.want {
				if items[i].text != w {
					t.Fatalf("item %d = %q, want %q", i, items[i].text, w)
				}
			}
		})
	}
}

func TestCollectLinksLabels(t *testing.T) {
	items, err := collectLinks(nil, "# c\na\n\nb\n", true)
	if err != nil || items[0].label != "-link-file line 2" || items[1].label != "-link-file line 4" {
		t.Fatalf("%v %v", items, err)
	}
}

func TestHasLinkArg(t *testing.T) {
	if hasLinkArg(nil) || hasLinkArg([]string{" "}) || !hasLinkArg([]string{"", "a"}) {
		t.Fatal("hasLinkArg")
	}
}

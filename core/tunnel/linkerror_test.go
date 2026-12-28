package tunnel

import (
	"errors"
	"testing"
)

func TestLinkErrorCode(t *testing.T) {
	for link, want := range map[string]string{
		"hello":                             LinkNotALink,
		"https://example.org":               LinkNotALink,
		"passage://invalid":                 LinkNotALink,
		"%zz://":                            LinkDamaged,
		"passage://tunnel?v=9":              LinkNewer,
		"passage://tunnel?v=1&zone=x&key=y": LinkDamaged,
		"passage://tunnel?v=1&zone=t.example.org&key=!!": LinkDamaged,
		"passage://tunnel?v=1&zone=t.example.org&ipv6=7": LinkDamaged,
		"passage://add#v2.test":                          LinkDamaged,
		"passage://add#v2.":                              LinkDamaged,
		"https://passage.gluek.info/link#v2.zz":          LinkDamaged,
	} {
		_, err := ImportLink(Config{}, link, false)
		if got := LinkErrorCode(err); got != want {
			t.Errorf("%q: %q (%v), want %q", link, got, err, want)
		}
	}
	// The English detail stays as it was.
	_, err := ImportLink(Config{}, "hello", false)
	if err.Error() != "not a passage://tunnel link" {
		t.Error(err)
	}
	if got := LinkErrorCode(ErrSubscriptionClosed); got != LinkClosed {
		t.Error(got)
	}
	if got := LinkErrorCode(errors.New("disk full")); got != "" {
		t.Error(got)
	}
	for text, want := range map[string]string{
		"unsupported required feature: update Passage": LinkNewer,
		"no supported routes: update Passage":          LinkNewer,
		"installed route limit":                        LinkRouteLimit,
		"too many installed routes":                    LinkRouteLimit,
		"unsupported or duplicate installed route":     LinkDamaged,
		"invalid CBOR":                                 LinkDamaged,
		"not a v2 link":                                LinkNotALink,
	} {
		if got := LinkErrorCode(badLink(errors.New(text))); got != want {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
	}
}

package stale

import (
	"encoding/json"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

const day = 24 * time.Hour

func sub(lastOK, lastTry time.Time, code string) Sub {
	return Sub{ID: "a", Name: "Example", LastOK: lastOK.Unix(), LastTry: lastTry.Unix(), LastError: code}
}

func TestRoutesOverdue(t *testing.T) {
	now := t0.Add(time.Hour)
	old := t0.Add(-7 * day)
	for name, tc := range map[string]struct {
		sub  Sub
		want int // days, 0 = no notice
	}{
		"failed since start":       {sub(old, now, "network"), 7},
		"every failure counts":     {sub(old, now, "signature"), 7},
		"not tried since start":    {sub(old, t0.Add(-day), "network"), 0},
		"not modified":             {sub(old, now, "unchanged"), 0},
		"success":                  {sub(old, now, ""), 0},
		"collision":                {sub(old, now, "collision"), 0},
		"exactly five days":        {sub(now.Add(-RoutesAfter), now, "network"), 0},
		"just over five days":      {sub(now.Add(-RoutesAfter-time.Second), now, "network"), 5},
		"checked yesterday":        {sub(t0.Add(-day), now, "network"), 0},
		"last check in the future": {sub(now.Add(30*day), now, "network"), 0},
		"never succeeded":          {Sub{ID: "a", LastTry: now.Unix(), LastError: "network"}, 0},
		"closed":                   {Sub{ID: "a", Closed: true, LastOK: old.Unix(), LastTry: now.Unix(), LastError: "network"}, 0},
	} {
		var r Routes
		r.Start(t0, []Sub{sub(old, t0.Add(-day), "network")})
		got := r.Overdue(now, []Sub{tc.sub})
		days := 0
		if len(got) == 1 {
			days = got[0].Days
		}
		if days != tc.want {
			t.Errorf("%s: %d days, want %d", name, days, tc.want)
		}
	}
}

// A phone that was off or offline for a week must try before it complains, and
// a new start or a returned network asks for a new try.
func TestRoutesStartResetsAttempts(t *testing.T) {
	old := t0.Add(-7 * day)
	var r Routes
	r.Start(t0, []Sub{sub(old, old, "")})
	failed := sub(old, t0.Add(time.Minute), "network")
	if got := r.Overdue(t0.Add(time.Hour), []Sub{failed}); len(got) != 1 {
		t.Fatalf("after a failed try: %v", got)
	}
	r.Start(t0.Add(2*time.Hour), []Sub{failed})
	if got := r.Overdue(t0.Add(3*time.Hour), []Sub{failed}); got != nil {
		t.Fatalf("restart or network return: %v", got)
	}
	again := sub(old, t0.Add(150*time.Minute), "network")
	if got := r.Overdue(t0.Add(3*time.Hour), []Sub{again}); len(got) != 1 {
		t.Fatalf("after the next failed try: %v", got)
	}
	ok := sub(t0.Add(4*time.Hour), t0.Add(4*time.Hour), "")
	if got := r.Overdue(t0.Add(5*time.Hour), []Sub{ok}); got != nil {
		t.Fatalf("after a success: %v", got)
	}
}

// A clock that was behind at the start must not turn an older stored attempt
// into one made since the start.
func TestRoutesWrongClockAtStart(t *testing.T) {
	stored := sub(t0.Add(-7*day), t0.Add(-day), "network")
	var r Routes
	r.Start(t0.Add(-1000*day), []Sub{stored})
	if got := r.Overdue(t0, []Sub{stored}); got != nil {
		t.Fatalf("notice without a new try: %v", got)
	}
}

func TestUpdateBehind(t *testing.T) {
	var u Update
	u.Start("1.0.0", t0)
	u.Checked(t0, "1.0.1")
	if k, _ := u.Due(t0.Add(VersionAfter-time.Second), false); k != None {
		t.Fatalf("before 14 days: %v", k)
	}
	if k, d := u.Due(t0.Add(VersionAfter), false); k != Behind || d != 14 {
		t.Fatalf("at 14 days: %v %d", k, d)
	}
	// Weekly releases do not restart the count.
	u.Checked(t0.Add(7*day), "1.0.2")
	u.Checked(t0.Add(13*day), "1.0.3")
	if k, d := u.Due(t0.Add(15*day), false); k != Behind || d != 15 || u.Newer != "1.0.3" {
		t.Fatalf("after further releases: %v %d %q", k, d, u.Newer)
	}
	// The state survives a restart.
	raw, _ := json.Marshal(u)
	var restored Update
	if err := json.Unmarshal(raw, &restored); err != nil || restored.Start("1.0.0", t0.Add(16*day)) {
		t.Fatalf("restart changed the state: %v %+v", err, restored)
	}
	if k, d := restored.Due(t0.Add(16*day), false); k != Behind || d != 16 {
		t.Fatalf("after a restart: %v %d", k, d)
	}
	if k, _ := restored.Due(t0.Add(-day), false); k != None {
		t.Fatalf("clock set back: %v", k)
	}
	if !restored.Start("1.0.3", t0.Add(17*day)) || restored.Newer != "" || restored.NewerSince != 0 {
		t.Fatalf("updating did not clear it: %+v", restored)
	}
	u.Checked(t0.Add(20*day), "")
	if k, _ := u.Due(t0.Add(40*day), false); k != None {
		t.Fatalf("latest version: %v", k)
	}
}

func TestUpdateRemindLater(t *testing.T) {
	var u Update
	u.Start("1.0.0", t0)
	u.Checked(t0, "1.0.1")
	at := t0.Add(VersionAfter)
	u.SnoozedAt = at.Unix()
	if !u.Snoozed(at.Add(RemindAfter - time.Second)) {
		t.Fatal("reminded too early")
	}
	if u.Snoozed(at.Add(RemindAfter)) {
		t.Fatal("not reminded after 14 days")
	}
	if !u.Snoozed(at.Add(-day)) {
		t.Fatal("a clock set back ended the pause")
	}
}

func TestUpdateNoCheck(t *testing.T) {
	var u Update
	u.Start("1.0.0", t0)
	later := t0.Add(CheckAfter)
	if k, _ := u.Due(later, false); k != None {
		t.Fatalf("not tried since the start: %v", k)
	}
	if k, d := u.Due(later, true); k != NoCheck || d != 14 {
		t.Fatalf("never checked: %v %d", k, d)
	}
	if k, _ := u.Due(later.Add(-time.Second), true); k != None {
		t.Fatalf("before 14 days: %v", k)
	}
	u.Checked(later, "")
	if k, _ := u.Due(later.Add(13*day), true); k != None {
		t.Fatalf("checked 13 days ago: %v", k)
	}
	if k, _ := u.Due(later.Add(-30*day), true); k != None {
		t.Fatalf("last check in the future: %v", k)
	}
	// A known newer version is the more useful thing to say.
	u.Checked(later, "1.0.1")
	if k, _ := u.Due(later.Add(30*day), true); k != Behind {
		t.Fatalf("known version: %v", k)
	}
}

func TestSlept(t *testing.T) {
	if Slept(time.Time{}, t0) || Slept(t0, t0.Add(SleptAfter)) || Slept(t0, t0.Add(-day)) || !Slept(t0, t0.Add(SleptAfter+time.Second)) {
		t.Fatal("wrong gap rule")
	}
}

package application

import "testing"

func TestPasswordsAndExplicitDeny(t *testing.T) {
	hash := PasswordHash("A-long-password_123")
	if !VerifyPassword(hash, "A-long-password_123") || VerifyPassword(hash, "wrong") || VerifyPassword("broken", "anything") {
		t.Fatal("password verifier")
	}
	en, e := NewEnforcer()
	if e != nil {
		t.Fatal(e)
	}
	if ok, e := en.Enforce("unknown_role", "repo:create"); e != nil || ok {
		t.Fatal("default deny for unknown role")
	}
	ok, e := en.Enforce("reporter", "repo:create")
	if e != nil || !ok {
		t.Fatal("project members must have full project permissions")
	}
	_, _ = en.AddPolicy("maintainer", "repo:create", "deny")
	ok, e = en.Enforce("maintainer", "repo:create")
	if e != nil || ok {
		t.Fatal("explicit deny must override allow")
	}
}

package main

import (
	"fmt"
	"testing"
)

func TestFails(t *testing.T) {
	t.Setenv("TEST_FAILS", "hello")

	panic("this test is expected to fail")

	got := mustGetenv("TEST_FAILS")
	if got != "hello" {
		t.Fatalf("mustGetenv() = %q, want %q", got, "hello")
	}
	t.Fatal("boo")
}

func TestMustGetenv_ReturnsValueWhenSet(t *testing.T) {
	t.Setenv("TEST_MUSTGETENV_SET", "hello")

	got := mustGetenv("TEST_MUSTGETENV_SET")
	if got != "hello" {
		t.Fatalf("mustGetenv() = %q, want %q", got, "hello")
	}
}

func TestMustGetenv_PanicsWhenUnset(t *testing.T) {
	const key = "TEST_MUSTGETENV_UNSET"
	t.Setenv(key, "")

	defer func() {
		r := recover()
		if r == nil {
			t.Fatal("mustGetenv() did not panic for unset env var")
		}

		got, ok := r.(string)
		if !ok {
			t.Fatalf("panic value type = %T, want string", r)
		}

		want := fmt.Sprintf("environment variable %s is not set", key)
		if got != want {
			t.Fatalf("panic message = %q, want %q", got, want)
		}
	}()

	_ = mustGetenv(key)
}

package collector

import "testing"

func TestEventConnectString(t *testing.T) {
	if got := EventConnect.String(); got != "connect" {
		t.Errorf("EventConnect.String() = %q, want %q", got, "connect")
	}
}

func TestEventDNSString(t *testing.T) {
	if got := EventDNS.String(); got != "dns" {
		t.Errorf("EventDNS.String() = %q, want %q", got, "dns")
	}
}

func TestEventResolverContactString(t *testing.T) {
	if got := EventResolverContact.String(); got != "resolver" {
		t.Errorf("EventResolverContact.String() = %q, want %q", got, "resolver")
	}
	// Appended last: the existing kinds must keep their numeric values.
	if EventResolverContact != EventDNS+1 {
		t.Errorf("EventResolverContact = %d, want EventDNS+1", EventResolverContact)
	}
}

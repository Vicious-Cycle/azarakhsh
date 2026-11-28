package router

import "testing"

func TestDomainTrieMatch(t *testing.T) {
	tr := NewDomesticTrie()
	if !tr.Match("bank.shaparak.ir") {
		t.Fatal("expected bank.shaparak.ir to match")
	}
	if !tr.Match("SUB.DIGIKALA.COM.") {
		t.Fatal("expected SUB.DIGIKALA.COM. to match")
	}
	if tr.Match("google.com") {
		t.Fatal("google.com must not match domestic trie")
	}
	tr.Add("custom.local")
	if !tr.Match("api.custom.local") {
		t.Fatal("expected api.custom.local to match")
	}
}

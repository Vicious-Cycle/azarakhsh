package router

import (
	"strings"
	"sync"
)

type trieNode struct {
	children map[string]*trieNode
	terminal bool
}

// DomainTrie is a compact reverse-label suffix trie for O(labels) domain matching
// (e.g., ".ir" and domestic banking/government suffixes) with minimal RAM.
type DomainTrie struct {
	mu   sync.RWMutex
	root *trieNode
}

var defaultDomesticTrie = NewDomesticTrie()

// DefaultDomesticTrie returns the built-in lightweight suffix trie for domestic direct bypass.
func DefaultDomesticTrie() *DomainTrie { return defaultDomesticTrie }

// NewDomesticTrie creates a pre-populated suffix trie for .ir and common domestic suffixes.
func NewDomesticTrie() *DomainTrie {
	t := &DomainTrie{root: &trieNode{children: make(map[string]*trieNode)}}
	for _, s := range []string{
		"ir",
		"shaparak.ir",
		"bmi.ir",
		"mellat.ir",
		"tejaratbank.ir",
		"saderat.ir",
		"melli.ir",
		"digikala.com",
		"snapp.ir",
		"divar.ir",
		"aparat.com",
		"telewebion.com",
		"rubika.ir",
		"eitaa.com",
		"bale.ai",
		"soroush.ir",
	} {
		t.Add(s)
	}
	return t
}

// Add inserts a domain or suffix (e.g., "ir" or "shaparak.ir") into the trie.
func (t *DomainTrie) Add(domain string) {
	d := strings.ToLower(strings.Trim(strings.TrimSpace(domain), "."))
	if d == "" {
		return
	}
	parts := strings.Split(d, ".")
	t.mu.Lock()
	defer t.mu.Unlock()
	cur := t.root
	for i := len(parts) - 1; i >= 0; i-- {
		lbl := parts[i]
		if cur.children == nil {
			cur.children = make(map[string]*trieNode)
		}
		nxt, ok := cur.children[lbl]
		if !ok {
			nxt = &trieNode{}
			cur.children[lbl] = nxt
		}
		cur = nxt
	}
	cur.terminal = true
}

// Match reports whether host matches any domain or suffix in the trie.
func (t *DomainTrie) Match(host string) bool {
	h := strings.ToLower(strings.Trim(strings.TrimSpace(host), "."))
	if h == "" {
		return false
	}
	parts := strings.Split(h, ".")
	t.mu.RLock()
	defer t.mu.RUnlock()
	cur := t.root
	for i := len(parts) - 1; i >= 0; i-- {
		if cur.terminal {
			return true
		}
		if cur.children == nil {
			return false
		}
		nxt, ok := cur.children[parts[i]]
		if !ok {
			return false
		}
		cur = nxt
	}
	return cur.terminal
}

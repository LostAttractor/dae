// SPDX-License-Identifier: AGPL-3.0-only

package dnswire

import (
	"errors"
	"testing"

	dns "github.com/miekg/dns"
)

func TestUnpackAndValidate(t *testing.T) {
	query := new(dns.Msg).SetQuestion("example.test.", dns.TypeA)
	wire, err := query.Pack()
	if err != nil {
		t.Fatal(err)
	}
	var unpacked dns.Msg
	if err := UnpackMessage(wire, &unpacked); err != nil {
		t.Fatal(err)
	}
	if err := UnpackMessage(append(wire, 0x00), &unpacked); !errors.Is(err, ErrBadDnsResponse) {
		t.Fatalf("expected trailing-bytes error, got %v", err)
	}
	if err := UnpackMessage(wire[:5], &unpacked); !errors.Is(err, ErrBadDnsResponse) {
		t.Fatalf("expected truncated error, got %v", err)
	}
	if err := CheckMessageSize(65535); err != nil {
		t.Fatal(err)
	}
	if err := CheckMessageSize(65536); err == nil {
		t.Fatal("expected size error")
	}

	reply := new(dns.Msg).SetReply(query)
	if err := ValidateResponse(query, reply, query.Id); err != nil {
		t.Fatal(err)
	}
	if err := ValidateResponse(query, reply, query.Id+1); !errors.Is(err, ErrBadDnsResponse) {
		t.Fatalf("expected ID mismatch, got %v", err)
	}

	neg := new(dns.Msg).SetRcode(query, dns.RcodeServerFailure)
	neg.Question = nil
	if err := ValidateResponse(query, neg, query.Id); !errors.Is(err, ErrBadDnsResponse) {
		t.Fatalf("expected strict empty question error, got %v", err)
	}
	if err := ValidateResponseAllowEmptyQuestion(query, neg, query.Id); err != nil {
		t.Fatal(err)
	}
	if len(neg.Question) != 1 || neg.Question[0].Name != "example.test." {
		t.Fatalf("question was not restored: %+v", neg.Question)
	}
}

package nanoca

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"
)

type yesGate struct{}

func (yesGate) AuthorizeUnattested(context.Context, UnattestedRequest) (bool, error) {
	return true, nil
}

// unattestedOrder stores an order whose one authorization was validated
// without attestation, and returns a CA over that storage.
func unattestedOrder(t *testing.T, gate UnattestedAuthorizer) (*CA, *Order) {
	t.Helper()
	ca := &CA{logger: slog.New(slog.DiscardHandler), storage: newStorageMachine(NewMemoryStorage()), unattested: gate}

	now := time.Now()
	expires := now.Add(time.Hour)
	if err := ca.storage.CreateAccount(t.Context(), &Account{ID: "acct", Status: "valid", KeyThumbprint: "thumb", CreatedAt: now}); err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}
	order := &Order{ID: "order", AccountID: "acct", Status: OrderStatusReady, Expires: &expires, AuthorizationIDs: []string{"authz"}, CreatedAt: now}
	authz := &Authorization{
		ID:           "authz",
		Status:       AuthzStatusValid,
		Expires:      &expires,
		Identifier:   Identifier{Type: IdentifierTypePermanentIdentifier, Value: "token"},
		ChallengeIDs: []string{"chal"},
		AccountID:    "acct",
		OrderID:      "order",
		CreatedAt:    now,
	}
	challenge := &Challenge{ID: "chal", AuthzID: "authz", Type: ChallengeTypeDeviceAttest01, Token: "tok", CreatedAt: now}
	challenge.settleValidUnattested(now)
	if err := ca.storage.CreateOrder(t.Context(), order, []*Authorization{authz}, []*Challenge{challenge}); err != nil {
		t.Fatalf("CreateOrder() error = %v", err)
	}
	return ca, order
}

// A stored unattested challenge on an instance without the gate is this
// instance's configuration, like a missing verifier, so finalize stays
// retriable rather than issuing a certificate that names no device from an
// attesting CA.
func TestUnattestedOrderWithoutGateIsRetriable(t *testing.T) {
	t.Parallel()
	ca, order := unattestedOrder(t, nil)
	_, err := ca.deviceInfosForOrder(t.Context(), order)
	if err == nil {
		t.Fatal("deviceInfosForOrder() succeeded without the gate")
	}
	if _, ok := errors.AsType[*Problem](err); ok {
		t.Errorf("error = %v is a problem, which failOrder treats as terminal", err)
	}
}

func TestUnattestedOrderWithGateYieldsNoDevice(t *testing.T) {
	t.Parallel()
	ca, order := unattestedOrder(t, yesGate{})
	got, err := ca.deviceInfosForOrder(t.Context(), order)
	if err != nil {
		t.Fatalf("deviceInfosForOrder() error = %v", err)
	}
	if len(got) != 0 {
		t.Errorf("deviceInfosForOrder() = %+v, want no devices", got)
	}
}

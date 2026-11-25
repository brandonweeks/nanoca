package nanoca

import (
	"context"
	"fmt"
	"time"
)

// decideUnattested is validateChallenge's verdict for a device-attest-01
// answer without an attestation object: the UnattestedAuthorizer stands in
// for the verifier and the Authorizer.
func (ca *CA) decideUnattested(ctx context.Context, challenge *Challenge, authz *Authorization) (func(*Challenge), error) {
	authorized, err := ca.unattested.AuthorizeUnattested(ctx, UnattestedRequest{
		Identifier:  authz.Identifier,
		AccountID:   authz.AccountID,
		OrderID:     authz.OrderID,
		ChallengeID: challenge.ID,
	})
	if err != nil {
		ca.logger.ErrorContext(ctx, "Unattested authorization check failed", "challenge_id", challenge.ID, "error", err)
		// Only the text, not the chain: a gate error is a backend
		// condition, even a *Problem.
		return nil, fmt.Errorf("unattested authorizer: %s", err.Error())
	}
	if !authorized {
		ca.logger.WarnContext(ctx, "Unattested device not authorized", "challenge_id", challenge.ID)
		return nil, Unauthorized("Device not authorized for certificate issuance")
	}
	return func(c *Challenge) { c.settleValidUnattested(time.Now()) }, nil
}

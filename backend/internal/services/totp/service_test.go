// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package totp

import (
	"context"
	"testing"

	userV2 "github.com/zitadel/zitadel-go/v3/pkg/client/zitadel/user/v2"
	"google.golang.org/grpc"
)

// fakeUsers answers the two listing calls ListMFADevices makes; any other call panics through the
// nil embedded client.
type fakeUsers struct {
	userV2.UserServiceClient
	factors  []*userV2.AuthFactor
	passkeys []*userV2.Passkey
}

func (f fakeUsers) ListAuthenticationFactors(context.Context, *userV2.ListAuthenticationFactorsRequest, ...grpc.CallOption) (*userV2.ListAuthenticationFactorsResponse, error) {
	return &userV2.ListAuthenticationFactorsResponse{Result: f.factors}, nil
}

func (f fakeUsers) ListPasskeys(context.Context, *userV2.ListPasskeysRequest, ...grpc.CallOption) (*userV2.ListPasskeysResponse, error) {
	return &userV2.ListPasskeysResponse{Result: f.passkeys}, nil
}

// TestListMFADevicesGivesEachFactorAnID pins that every listed device has an id, so the JSON:API
// resource the settings page receives can be told apart and addressed. The identity provider holds at
// most one authenticator app, one SMS and one email factor per user, so each of those has a fixed id;
// a security key and a passkey keep the identity provider's own.
func TestListMFADevicesGivesEachFactorAnID(t *testing.T) {
	ready := userV2.AuthFactorState_AUTH_FACTOR_STATE_READY
	users := fakeUsers{
		factors: []*userV2.AuthFactor{
			{State: ready, Type: &userV2.AuthFactor_Otp{Otp: &userV2.AuthFactorOTP{}}},
			{State: ready, Type: &userV2.AuthFactor_U2F{U2F: &userV2.AuthFactorU2F{Id: "u2f-1", Name: "Desk key"}}},
			{State: ready, Type: &userV2.AuthFactor_U2F{U2F: &userV2.AuthFactorU2F{Id: "u2f-2"}}},
			{State: ready, Type: &userV2.AuthFactor_OtpSms{OtpSms: &userV2.AuthFactorOTPSMS{}}},
			{State: ready, Type: &userV2.AuthFactor_OtpEmail{OtpEmail: &userV2.AuthFactorOTPEmail{}}},
		},
		passkeys: []*userV2.Passkey{{Id: "pk-1", Name: "Laptop"}},
	}
	s := &Service{userService: users, ctx: context.Background()}

	devices, err := s.ListMFADevices("user-1")
	if err != nil {
		t.Fatal(err)
	}
	want := []struct{ id, typ, name string }{
		{"otp", "TOTP", "Authenticator App"},
		{"u2f-1", "U2F", "Security Key (U2F)"},
		{"u2f-2", "U2F", "Security Key (U2F)"},
		{"otp-sms", "OTP_SMS", "SMS One-Time Password"},
		{"otp-email", "OTP_EMAIL", "Email One-Time Password"},
		{"pk-1", "PASSKEY", "Laptop"},
	}
	if len(devices) != len(want) {
		t.Fatalf("listed %d devices, want %d", len(devices), len(want))
	}
	for i, w := range want {
		d := devices[i]
		if d.ID != w.id || d.Type != w.typ || d.Name != w.name {
			t.Errorf("device %d = {%q %q %q}, want {%q %q %q}", i, d.ID, d.Type, d.Name, w.id, w.typ, w.name)
		}
	}
}

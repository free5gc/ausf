package factory

import (
	"strings"
	"testing"
	"time"

	"github.com/asaskevich/govalidator"

	"github.com/free5gc/util/nfheartbeat"
)

func TestGetNfHeartBeatTimer(t *testing.T) {
	tests := []struct {
		name string
		cfg  *Config
		want int32
	}{
		{
			name: "no configuration section",
			cfg:  &Config{},
			want: nfheartbeat.DefaultTimer,
		},
		{
			name: "option absent",
			cfg:  &Config{Configuration: &Configuration{}},
			want: nfheartbeat.DefaultTimer,
		},
		{
			name: "option set",
			cfg:  &Config{Configuration: &Configuration{NfHeartBeatTimer: 45}},
			want: 45,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.cfg.GetNfHeartBeatTimer(); got != tt.want {
				t.Errorf("GetNfHeartBeatTimer() = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestNfHeartBeatTimerRange(t *testing.T) {
	// The range(1|3600) struct tag cannot reference constants; keep it aligned
	// with the bounds the NRF profile validator enforces.
	if nfheartbeat.MinTimer != 1 || nfheartbeat.MaxTimer != 3600 {
		t.Fatalf("range(1|3600) tag out of sync with nfheartbeat bounds [%d, %d]",
			nfheartbeat.MinTimer, nfheartbeat.MaxTimer)
	}

	tests := []struct {
		name    string
		timer   int32
		wantErr bool
	}{
		{name: "absent is optional", timer: 0},
		{name: "lower bound", timer: nfheartbeat.MinTimer},
		{name: "upper bound of 1 hour", timer: nfheartbeat.MaxTimer},
		{name: "above the upper bound", timer: nfheartbeat.MaxTimer + 1, wantErr: true},
		{name: "negative", timer: -1, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := govalidator.ValidateStruct(&Configuration{NfHeartBeatTimer: tt.timer})

			fieldErr := govalidator.ErrorByField(err, "NfHeartBeatTimer")
			if gotErr := fieldErr != ""; gotErr != tt.wantErr {
				t.Errorf("nfHeartBeatTimer %d: field error = %q, want error %v", tt.timer, fieldErr, tt.wantErr)
			}
		})
	}
}

func TestUeAuthContextExpire(t *testing.T) {
	var unset Config
	if got := unset.GetUeAuthContextExpire(); got != 0 {
		t.Errorf("unset ueAuthContextExpire = %s, want 0 (reaper off)", got)
	}

	for _, tt := range []struct {
		name    string
		expire  time.Duration
		wantErr bool
	}{
		{name: "zero disables the reaper", expire: 0},
		{name: "hours", expire: 2 * time.Hour},
		{name: "negative", expire: -5 * time.Second, wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := &Configuration{UeAuthContextExpire: &tt.expire}
			// The other required fields are unset, so validate() always fails;
			// only whether it names ueAuthContextExpire is under test.
			_, err := c.validate()
			named := err != nil && strings.Contains(err.Error(), "ueAuthContextExpire")
			if named != tt.wantErr {
				t.Errorf("validate() error = %v, names ueAuthContextExpire = %v, want %v", err, named, tt.wantErr)
			}
		})
	}
}

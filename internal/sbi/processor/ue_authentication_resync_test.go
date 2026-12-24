package processor

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/h2non/gock"
	"github.com/stretchr/testify/require"

	ausf_context "github.com/free5gc/ausf/internal/context"
	"github.com/free5gc/openapi/models"
)

const (
	resyncSupi       = "imsi-208930000000001"
	resyncSuci       = "suci-0-208-93-0000-0-0-0000000001"
	resyncSnName     = "5G:mnc093.mcc208.3gppnetwork.org"
	resyncStoredRand = "0123456789abcdef0123456789abcdef"
	resyncAuts       = "00112233445566778899aabbccdd"
	resyncAuthCtxId  = "0b6f4a43-6d1c-4a8e-9d36-2f6f3f0b9a51"
)

// newResyncTestProcessor stores an authentication context under resyncAuthCtxId and
// mocks NRF discovery and the UDM. The UDM rejects every request, as the real
// one would for these made-up AUTS values; the returned slice records the
// resynchronizationInfo of each request it received.
func newResyncTestProcessor(t *testing.T) (*Processor, *[]models.Udm_UEAU_ResynchronizationInfo) {
	p := newTestProcessor(t)
	ausf_context.GetSelf().AddAuthCtx(resyncAuthCtxId, &ausf_context.AusfUeContext{
		Supi:               resyncSupi,
		SupiOrSuci:         resyncSuci,
		ServingNetworkName: resyncSnName,
		AuthStatus:         models.Ausf_UEAU_AuthResult_ONGOING,
		Rand:               resyncStoredRand,
	})

	forwarded := []models.Udm_UEAU_ResynchronizationInfo{}
	gock.New("http://127.0.0.3:8000").Post("/nudm-ueau/v1/" + resyncSuci + "/security-information/generate-auth-data").
		Persist().
		AddMatcher(func(r *http.Request, _ *gock.Request) (bool, error) {
			body, err := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(body))
			var req models.Udm_UEAU_AuthenticationInfoRequest
			if err == nil {
				err = json.Unmarshal(body, &req)
			}
			if err == nil && req.ResynchronizationInfo != nil {
				forwarded = append(forwarded, *req.ResynchronizationInfo)
			}
			return err == nil, err
		}).
		Reply(http.StatusForbidden).
		JSON(models.ProblemDetails{Status: http.StatusForbidden, Cause: "AUTHENTICATION_REJECTED"})
	return p, &forwarded
}

func TestUeAuthResyncBindsRandToAuthContext(t *testing.T) {
	testCases := []struct {
		name      string
		rand      string
		snName    string
		forwarded bool
	}{
		{"RAND of the context", resyncStoredRand, resyncSnName, true},
		{"RAND of the context in upper case", "0123456789ABCDEF0123456789ABCDEF", resyncSnName, true},
		{"RAND of another challenge", "fedcba9876543210fedcba9876543210", resyncSnName, false},
		{"other serving network", resyncStoredRand, "5G:mnc001.mcc001.3gppnetwork.org", false},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			p, forwarded := newResyncTestProcessor(t)
			rec := httptest.NewRecorder()
			ginCtx, _ := gin.CreateTestContext(rec)
			p.UeAuthPostRequestProcedure(ginCtx, models.Ausf_UEAU_AuthenticationInfo{
				SupiOrSuci:         resyncSuci,
				ServingNetworkName: tc.snName,
				ResynchronizationInfo: &models.Udm_UEAU_ResynchronizationInfo{
					Rand: tc.rand, Auts: resyncAuts,
				},
			})

			require.Equal(t, http.StatusForbidden, rec.Code)
			if tc.forwarded {
				require.Equal(t, []models.Udm_UEAU_ResynchronizationInfo{{Rand: tc.rand, Auts: resyncAuts}}, *forwarded)
			} else {
				require.Empty(t, *forwarded, "request must not reach the UDM")
			}
		})
	}
}

func TestEapAkaPrimeSynchronizationFailureUsesContextRand(t *testing.T) {
	p, forwarded := newResyncTestProcessor(t)
	auts, err := hex.DecodeString(resyncAuts)
	require.NoError(t, err)
	// EAP-Response/AKA'-Synchronization-Failure carrying AT_AUTS and AT_KDF, but no RAND.
	pkt := append([]byte{
		2, 1, 0, 28, ausf_context.EAP_AKA_PRIME_TYPENUM, ausf_context.AKA_SYNCHRONIZATION_FAILURE_SUBTYPE, 0, 0,
		ausf_context.AT_AUTS_ATTRIBUTE, 4,
	}, auts...)
	pkt = append(pkt, ausf_context.AT_KDF_ATTRIBUTE, 1, 0, 1)

	ginCtx, _ := gin.CreateTestContext(httptest.NewRecorder())
	p.EapAuthComfirmRequestProcedure(ginCtx,
		models.Ausf_UEAU_EapSession{EapPayload: base64.StdEncoding.EncodeToString(pkt)}, resyncAuthCtxId)

	require.Equal(t, []models.Udm_UEAU_ResynchronizationInfo{{Rand: resyncStoredRand, Auts: resyncAuts}}, *forwarded)
}

// A resynchronisation replaces the authentication that it names under its
// authCtxId, so the RAND of the replaced challenge is not accepted again
// (TS 33.501 clause 6.1.3.3.2).
func TestUeAuthResyncKeepsAuthCtxId(t *testing.T) {
	const (
		authCtxId = "6a3e2c1d-8f47-4b19-a0d5-93c7e8f1b264"
		supi      = "imsi-208930000000004"
		suci      = "suci-0-208-93-0000-0-0-0000000004"
	)
	p := newTestProcessor(t)
	oldRand := strings.Repeat("44", 16)
	ausf_context.GetSelf().AddAuthCtx(authCtxId, &ausf_context.AusfUeContext{
		Supi:               supi,
		SupiOrSuci:         suci,
		ServingNetworkName: resyncSnName,
		AuthStatus:         models.Ausf_UEAU_AuthResult_ONGOING,
		Rand:               oldRand,
	})
	newRand := strings.Repeat("55", 16)
	gock.New("http://127.0.0.3:8000").
		Post("/nudm-ueau/v1/" + suci + "/security-information/generate-auth-data").
		Reply(http.StatusOK).
		JSON(models.Udm_UEAU_AuthenticationInfoResult{
			AuthType: models.Udm_UEAU_AuthType_5_G_AKA,
			Supi:     supi,
			AuthenticationVector: &models.Udm_UEAU_AuthenticationVector{
				AvType: models.Udm_UEAU_AvType_5_G_HE_AKA, Rand: newRand, Autn: strings.Repeat("33", 16),
				XresStar: strings.Repeat("bb", 16), Kausf: strings.Repeat("b2", 32),
			},
		})
	resync := func() *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		ginCtx, _ := gin.CreateTestContext(rec)
		p.UeAuthPostRequestProcedure(ginCtx, models.Ausf_UEAU_AuthenticationInfo{
			SupiOrSuci:         suci,
			ServingNetworkName: resyncSnName,
			ResynchronizationInfo: &models.Udm_UEAU_ResynchronizationInfo{
				Rand: oldRand, Auts: resyncAuts,
			},
		})
		return rec
	}

	rec := resync()
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	require.True(t, strings.HasSuffix(rec.Header().Get("Location"), "/ue-authentications/"+authCtxId))
	got, ok := ausf_context.GetSelf().GetAuthCtx(authCtxId)
	require.True(t, ok)
	require.Equal(t, newRand, got.Rand)

	rec = resync()
	require.Equal(t, http.StatusForbidden, rec.Code, "the replaced challenge is resynchronised again")
}

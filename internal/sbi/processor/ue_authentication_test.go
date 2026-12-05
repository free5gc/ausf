package processor

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/h2non/gock"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	ausf_context "github.com/free5gc/ausf/internal/context"
	"github.com/free5gc/ausf/internal/sbi/consumer"
	"github.com/free5gc/ausf/pkg/app"
	"github.com/free5gc/ausf/pkg/factory"
	"github.com/free5gc/openapi"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/util/ueauth"
)

func TestAuth5gAkaConfirmRejectsMissingResStar(t *testing.T) {
	gin.SetMode(gin.TestMode)
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)

	processor := &Processor{}
	processor.Auth5gAkaComfirmRequestProcedure(
		c,
		models.Ausf_UEAU_ConfirmationData{},
		"suci-0-001-01-0000-0-0-0000000001",
	)

	require.Equal(t, http.StatusBadRequest, recorder.Code)
	var problemDetails models.ProblemDetails
	require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &problemDetails))
	require.Equal(t, "MANDATORY_IE_MISSING", problemDetails.Cause)
}

type testApp struct {
	*app.MockApp
	consumer *consumer.Consumer
}

func (a *testApp) Consumer() *consumer.Consumer { return a.consumer }

// newTestProcessor returns a processor whose NRF discovery finds a UDM at
// http://127.0.0.3:8000; the caller mocks the UDM.
func newTestProcessor(t *testing.T) *Processor {
	gin.SetMode(gin.TestMode)
	factory.AusfConfig = &factory.Config{
		Info: &factory.Info{Version: "1.0.3"},
		Configuration: &factory.Configuration{
			Sbi:    &factory.Sbi{Scheme: "http", RegisterIPv4: "127.0.0.9", Port: 8000},
			NrfUri: "http://nrf.test",
		},
	}
	ausf_context.Init()

	openapi.InterceptInnerHttp2Client(t, false)
	t.Cleanup(gock.Off)
	gock.New("http://nrf.test").Get("/nnrf-disc/v1/nf-instances").Persist().Reply(http.StatusOK).
		JSON(map[string]interface{}{"nfInstances": []interface{}{map[string]interface{}{
			"nfInstanceId": "udm", "nfType": "UDM", "nfStatus": "REGISTERED",
			"nfServices": []interface{}{map[string]interface{}{
				"serviceInstanceId": "1", "serviceName": "nudm-ueau", "scheme": "http",
				"nfServiceStatus": "REGISTERED",
				"versions":        []interface{}{map[string]interface{}{"apiVersionInUri": "v1"}},
				"ipEndPoints":     []interface{}{map[string]interface{}{"ipv4Address": "127.0.0.3", "port": 8000}},
			}},
		}}})

	mockApp := app.NewMockApp(gomock.NewController(t))
	mockApp.EXPECT().Context().Return(ausf_context.GetSelf()).AnyTimes()
	c, err := consumer.NewConsumer(mockApp)
	require.NoError(t, err)
	p, err := NewProcessor(&testApp{MockApp: mockApp, consumer: c})
	require.NoError(t, err)
	return p
}

// Two 5G AKA authentications of one subscriber, under two SUCIs, run at the
// same time. Each confirmation must be checked against the XRES* of its own
// authentication and return its own KSEAF, and moves that authentication to
// the SUPI.
func TestAuth5gAkaConfirmKeepsEachAuthenticationOfOneSupi(t *testing.T) {
	const (
		supi   = "imsi-208930000000001"
		snName = "5G:mnc093.mcc208.3gppnetwork.org"
	)
	auths := []struct {
		suci, rand, xresStar, kausf string
		authCtxId                   string
	}{
		{
			suci:     "suci-0-208-93-0000-0-0-0000000001",
			rand:     "11111111111111111111111111111111",
			xresStar: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			kausf:    strings.Repeat("a1", 32),
		},
		{
			suci:     "suci-0-208-93-9999-0-0-0000000001",
			rand:     "22222222222222222222222222222222",
			xresStar: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
			kausf:    strings.Repeat("b2", 32),
		},
	}

	p := newTestProcessor(t)
	t.Cleanup(func() { ausf_context.GetSelf().RemoveUEAuthenticationContext(supi) })
	for _, a := range auths {
		gock.New("http://127.0.0.3:8000").
			Post("/nudm-ueau/v1/" + a.suci + "/security-information/generate-auth-data").
			Reply(http.StatusOK).
			JSON(models.Udm_UEAU_AuthenticationInfoResult{
				AuthType: models.Udm_UEAU_AuthType_5_G_AKA,
				Supi:     supi,
				AuthenticationVector: &models.Udm_UEAU_AuthenticationVector{
					AvType:   models.Udm_UEAU_AvType_5_G_HE_AKA,
					Rand:     a.rand,
					Autn:     "33333333333333333333333333333333",
					XresStar: a.xresStar,
					Kausf:    a.kausf,
				},
			})
	}
	gock.New("http://127.0.0.3:8000").Post("/nudm-ueau/v1/.*/auth-events").Persist().
		Reply(http.StatusCreated).JSON(models.Udm_UEAU_AuthEvent{})

	for i := range auths {
		rec := httptest.NewRecorder()
		ginCtx, _ := gin.CreateTestContext(rec)
		p.UeAuthPostRequestProcedure(ginCtx, models.Ausf_UEAU_AuthenticationInfo{
			SupiOrSuci:         auths[i].suci,
			ServingNetworkName: snName,
		})
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		var authCtx models.Ausf_UEAU_UEAuthenticationCtx
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &authCtx))
		href := authCtx.Links["5g-aka"][0].Href
		_, path, _ := strings.Cut(href, "/ue-authentications/")
		auths[i].authCtxId = strings.TrimSuffix(path, "/5g-aka-confirmation")
	}

	for _, a := range auths {
		kausf, err := hex.DecodeString(a.kausf)
		require.NoError(t, err)
		kseaf, err := ueauth.GetKDFValue(kausf, ueauth.FC_FOR_KSEAF_DERIVATION, []byte(snName),
			ueauth.KDFLen([]byte(snName)))
		require.NoError(t, err)

		rec := httptest.NewRecorder()
		ginCtx, _ := gin.CreateTestContext(rec)
		resStar := a.xresStar
		p.Auth5gAkaComfirmRequestProcedure(ginCtx, models.Ausf_UEAU_ConfirmationData{ResStar: &resStar}, a.authCtxId)

		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var rsp models.Ausf_UEAU_ConfirmationDataResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &rsp))
		require.Equal(t, models.Ausf_UEAU_AuthResult_SUCCESS, rsp.AuthResult, "confirmation of %s", a.suci)
		require.Equal(t, supi, rsp.Supi)
		require.Equal(t, hex.EncodeToString(kseaf), rsp.Kseaf)

		_, inFlight := ausf_context.GetSelf().GetAuthCtx(a.authCtxId)
		require.False(t, inFlight, "authentication %s is still under its authCtxId", a.suci)
		confirmed, ok := ausf_context.GetSelf().UePool.Load(supi)
		require.True(t, ok)
		require.Equal(t, hex.EncodeToString(kseaf), confirmed.(*ausf_context.AusfUeContext).Kseaf)
	}
}

// Two authentications started by one SUCI run at the same time, as when a
// second REGISTRATION REQUEST repeats a UE's SUCI during its authentication.
// The UE's answer to its own challenge, the first, must be checked against that
// challenge: a 5G AKA confirmation, an EAP-AKA' response and a
// resynchronisation.
func TestUeAuthKeepsEachAuthenticationOfOneSuci(t *testing.T) {
	const (
		supi   = "imsi-208930000000001"
		suci   = "suci-0-208-93-0000-0-0-0000000001"
		snName = "5G:mnc093.mcc208.3gppnetwork.org"
		auts   = "00112233445566778899aabbccdd"
	)
	akaVectors := []models.Udm_UEAU_AuthenticationVector{
		{
			AvType: models.Udm_UEAU_AvType_5_G_HE_AKA, Rand: strings.Repeat("11", 16), Autn: strings.Repeat("33", 16),
			XresStar: strings.Repeat("aa", 16), Kausf: strings.Repeat("a1", 32),
		},
		{
			AvType: models.Udm_UEAU_AvType_5_G_HE_AKA, Rand: strings.Repeat("22", 16), Autn: strings.Repeat("33", 16),
			XresStar: strings.Repeat("bb", 16), Kausf: strings.Repeat("b2", 32),
		},
	}
	eapVectors := []models.Udm_UEAU_AuthenticationVector{
		{
			AvType: models.Udm_UEAU_AvType_EAP_AKA_PRIME, Rand: strings.Repeat("11", 16), Autn: strings.Repeat("33", 16),
			Xres: strings.Repeat("aa", 8), CkPrime: strings.Repeat("a1", 16), IkPrime: strings.Repeat("a2", 16),
		},
		{
			AvType: models.Udm_UEAU_AvType_EAP_AKA_PRIME, Rand: strings.Repeat("22", 16), Autn: strings.Repeat("33", 16),
			Xres: strings.Repeat("bb", 8), CkPrime: strings.Repeat("b1", 16), IkPrime: strings.Repeat("b2", 16),
		},
	}
	kseaf := func(t *testing.T, kausf []byte) string {
		k, err := ueauth.GetKDFValue(kausf, ueauth.FC_FOR_KSEAF_DERIVATION, []byte(snName),
			ueauth.KDFLen([]byte(snName)))
		require.NoError(t, err)
		return hex.EncodeToString(k)
	}
	// start runs one POST for suci per vector, and returns the processor, the
	// authCtxId of each authentication and the resynchronizationInfo that the
	// UDM received.
	start := func(t *testing.T, authType models.Udm_UEAU_AuthType, vectors []models.Udm_UEAU_AuthenticationVector) (
		*Processor, []string, *[]models.Udm_UEAU_ResynchronizationInfo,
	) {
		p := newTestProcessor(t)
		t.Cleanup(func() { ausf_context.GetSelf().RemoveUEAuthenticationContext(supi) })
		udmPath := "/nudm-ueau/v1/" + suci + "/security-information/generate-auth-data"
		for i := range vectors {
			gock.New("http://127.0.0.3:8000").Post(udmPath).Reply(http.StatusOK).
				JSON(models.Udm_UEAU_AuthenticationInfoResult{
					AuthType: authType, Supi: supi, AuthenticationVector: &vectors[i],
				})
		}
		forwarded := []models.Udm_UEAU_ResynchronizationInfo{}
		gock.New("http://127.0.0.3:8000").Post(udmPath).Persist().
			AddMatcher(func(r *http.Request, _ *gock.Request) (bool, error) {
				var req models.Udm_UEAU_AuthenticationInfoRequest
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					return false, err
				}
				if req.ResynchronizationInfo != nil {
					forwarded = append(forwarded, *req.ResynchronizationInfo)
				}
				return true, nil
			}).
			Reply(http.StatusForbidden).
			JSON(models.ProblemDetails{Status: http.StatusForbidden, Cause: "AUTHENTICATION_REJECTED"})
		gock.New("http://127.0.0.3:8000").Post("/nudm-ueau/v1/.*/auth-events").Persist().
			Reply(http.StatusCreated).JSON(models.Udm_UEAU_AuthEvent{})

		authCtxIds := make([]string, len(vectors))
		for i := range vectors {
			rec := httptest.NewRecorder()
			ginCtx, _ := gin.CreateTestContext(rec)
			p.UeAuthPostRequestProcedure(ginCtx, models.Ausf_UEAU_AuthenticationInfo{
				SupiOrSuci:         suci,
				ServingNetworkName: snName,
			})
			require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
			_, authCtxIds[i], _ = strings.Cut(rec.Header().Get("Location"), "/ue-authentications/")
		}
		return p, authCtxIds, &forwarded
	}

	t.Run("5G AKA confirmation", func(t *testing.T) {
		p, authCtxIds, _ := start(t, models.Udm_UEAU_AuthType_5_G_AKA, akaVectors)
		for i, v := range akaVectors {
			kausf, err := hex.DecodeString(v.Kausf)
			require.NoError(t, err)
			rec := httptest.NewRecorder()
			ginCtx, _ := gin.CreateTestContext(rec)
			resStar := v.XresStar
			p.Auth5gAkaComfirmRequestProcedure(ginCtx, models.Ausf_UEAU_ConfirmationData{ResStar: &resStar},
				authCtxIds[i])

			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			var rsp models.Ausf_UEAU_ConfirmationDataResponse
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &rsp))
			require.Equal(t, models.Ausf_UEAU_AuthResult_SUCCESS, rsp.AuthResult, "authentication %d", i)
			require.Equal(t, kseaf(t, kausf), rsp.Kseaf)
		}
	})

	t.Run("EAP-AKA' session", func(t *testing.T) {
		p, authCtxIds, _ := start(t, models.Udm_UEAU_AuthType_EAP_AKA_PRIME, eapVectors)
		v := eapVectors[0]
		_, kAut, _, _, emsk := eapAkaPrimePrf(v.IkPrime, v.CkPrime, strings.TrimPrefix(supi, "imsi-"))
		res, err := hex.DecodeString(v.Xres)
		require.NoError(t, err)
		rec := httptest.NewRecorder()
		ginCtx, _ := gin.CreateTestContext(rec)
		p.EapAuthComfirmRequestProcedure(ginCtx, models.Ausf_UEAU_EapSession{
			EapPayload: base64.StdEncoding.EncodeToString(eapChallengeResponse(kAut, res)),
		}, authCtxIds[0])

		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var rsp models.Ausf_UEAU_EapSession
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &rsp))
		require.Equal(t, models.Ausf_UEAU_AuthResult_SUCCESS, rsp.AuthResult)
		require.Equal(t, kseaf(t, emsk[:32]), rsp.KSeaf)
	})

	t.Run("5G AKA resynchronisation", func(t *testing.T) {
		p, _, forwarded := start(t, models.Udm_UEAU_AuthType_5_G_AKA, akaVectors)
		rec := httptest.NewRecorder()
		ginCtx, _ := gin.CreateTestContext(rec)
		resync := models.Udm_UEAU_ResynchronizationInfo{Rand: akaVectors[0].Rand, Auts: auts}
		p.UeAuthPostRequestProcedure(ginCtx, models.Ausf_UEAU_AuthenticationInfo{
			SupiOrSuci:            suci,
			ServingNetworkName:    snName,
			ResynchronizationInfo: &resync,
		})

		require.Equal(t, []models.Udm_UEAU_ResynchronizationInfo{resync}, *forwarded)
	})
}

// A resynchronisation whose new vector cannot be used must not replace the
// authentication context that the UE answered.
func TestUeAuthResyncWithUnusableVectorKeepsContext(t *testing.T) {
	p := newTestProcessor(t)
	previous := &ausf_context.AusfUeContext{
		Supi:               resyncSupi,
		SupiOrSuci:         resyncSuci,
		ServingNetworkName: resyncSnName,
		AuthStatus:         models.Ausf_UEAU_AuthResult_ONGOING,
		Rand:               resyncStoredRand,
	}
	ausf_context.GetSelf().AddAuthCtx(resyncSuci, previous)
	gock.New("http://127.0.0.3:8000").
		Post("/nudm-ueau/v1/" + resyncSuci + "/security-information/generate-auth-data").
		Reply(http.StatusOK).
		JSON(models.Udm_UEAU_AuthenticationInfoResult{
			AuthType: models.Udm_UEAU_AuthType_5_G_AKA,
			Supi:     resyncSupi,
			AuthenticationVector: &models.Udm_UEAU_AuthenticationVector{
				AvType:   models.Udm_UEAU_AvType_5_G_HE_AKA,
				Rand:     "22222222222222222222222222222222",
				Autn:     "33333333333333333333333333333333",
				XresStar: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
				Kausf:    "not a hexadecimal key",
			},
		})

	rec := httptest.NewRecorder()
	ginCtx, _ := gin.CreateTestContext(rec)
	p.UeAuthPostRequestProcedure(ginCtx, models.Ausf_UEAU_AuthenticationInfo{
		SupiOrSuci:         resyncSuci,
		ServingNetworkName: resyncSnName,
		ResynchronizationInfo: &models.Udm_UEAU_ResynchronizationInfo{
			Rand: resyncStoredRand, Auts: resyncAuts,
		},
	})

	require.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
	got, ok := ausf_context.GetSelf().GetAuthCtx(resyncSuci)
	require.True(t, ok)
	require.Same(t, previous, got)
}

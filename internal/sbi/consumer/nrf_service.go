package consumer

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	ausf_context "github.com/free5gc/ausf/internal/context"
	"github.com/free5gc/ausf/internal/logger"
	"github.com/free5gc/openapi"
	"github.com/free5gc/openapi/models"
	Nnrf_NFDiscovery "github.com/free5gc/openapi/nrf/NFDisc"
	Nnrf_NFManagement "github.com/free5gc/openapi/nrf/NFMgmt"
	sbi_metrics "github.com/free5gc/util/metrics/sbi"
	"github.com/free5gc/util/nfheartbeat"
	"github.com/free5gc/util/serviceuri"
)

const registerRetryInterval = 2 * time.Second

type nnrfService struct {
	consumer *Consumer

	nfMngmntMu sync.RWMutex
	nfDiscMu   sync.RWMutex

	nfMngmntClients map[string]*Nnrf_NFManagement.APIClient
	nfDiscClients   map[string]*Nnrf_NFDiscovery.APIClient

	heartbeat *nfheartbeat.Runner

	// Interval in seconds from the last registration response. Written before the heartbeat starts, then only on
	// the heartbeat goroutine.
	heartbeatTimer int32
}

func (s *nnrfService) getNFManagementClient(uri string) *Nnrf_NFManagement.APIClient {
	if uri == "" {
		return nil
	}
	s.nfMngmntMu.RLock()
	client, ok := s.nfMngmntClients[uri]
	s.nfMngmntMu.RUnlock()
	if ok {
		return client
	}

	s.nfMngmntMu.Lock()
	defer s.nfMngmntMu.Unlock()
	// Another caller may have stored a client while the read lock was down.
	if client, ok = s.nfMngmntClients[uri]; ok {
		return client
	}

	configuration := Nnrf_NFManagement.NewConfiguration()
	configuration.SetBasePath(uri)
	configuration.SetMetrics(sbi_metrics.SbiMetricHook)
	client = Nnrf_NFManagement.NewAPIClient(configuration)

	s.nfMngmntClients[uri] = client
	return client
}

func (s *nnrfService) getNFDiscClient(uri string) *Nnrf_NFDiscovery.APIClient {
	if uri == "" {
		return nil
	}
	s.nfDiscMu.RLock()
	client, ok := s.nfDiscClients[uri]
	s.nfDiscMu.RUnlock()
	if ok {
		return client
	}

	s.nfDiscMu.Lock()
	defer s.nfDiscMu.Unlock()
	// Another caller may have stored a client while the read lock was down.
	if client, ok = s.nfDiscClients[uri]; ok {
		return client
	}

	configuration := Nnrf_NFDiscovery.NewConfiguration()
	configuration.SetBasePath(uri)
	configuration.SetMetrics(sbi_metrics.SbiMetricHook)
	client = Nnrf_NFDiscovery.NewAPIClient(configuration)

	s.nfDiscClients[uri] = client
	return client
}

func (s *nnrfService) SendSearchNFInstances(
	nrfUri string, targetNfType,
	requestNfType models.Nrf_NFMgmt_NFType,
	param Nnrf_NFDiscovery.SearchNFInstancesRequest,
) (
	*models.Nrf_NFDisc_SearchResult, error,
) {
	// Set client and set url
	client := s.getNFDiscClient(nrfUri)
	if client == nil {
		return nil, openapi.ReportError("nrf not found")
	}

	ctx, _, err := s.consumer.Context().GetTokenCtxForNRF(models.Nrf_NFMgmt_ServiceName_NNRF_DISC)
	if err != nil {
		return nil, err
	}

	res, err := client.NFInstancesStoreApi.SearchNFInstances(ctx, &param)

	if err != nil || res == nil {
		logger.ConsumerLog.Errorf("SearchNFInstances failed: %+v", err)
		return nil, err
	}

	return res.Nrf_NFDisc_SearchResult, err
}

func (s *nnrfService) SendDeregisterNFInstance() (*models.ProblemDetails, error) {
	logger.ConsumerLog.Infof("[AUSF] Send Deregister NFInstance")

	ausfContext := s.consumer.Context()
	ctx, pd, err := ausfContext.GetTokenCtxForNRF(
		models.Nrf_NFMgmt_ServiceName_NNRF_NFM,
	)
	if err != nil {
		return pd, err
	}

	client := s.getNFManagementClient(ausfContext.NrfUri)
	if client == nil {
		return nil, openapi.ReportError("nrf not found")
	}

	request := &Nnrf_NFManagement.DeregisterNFInstanceRequest{
		NfInstanceID: &ausfContext.NfId,
	}

	_, err = client.NFInstanceIDDocumentApi.DeregisterNFInstance(ctx, request)
	var apiErr openapi.GenericOpenAPIError
	if errors.As(err, &apiErr) {
		// API error
		if deregNfError, okDeg := apiErr.Model().(Nnrf_NFManagement.DeregisterNFInstanceError); okDeg {
			return deregNfError.ProblemDetails, err
		}
		return nil, err
	}
	return nil, err
}

// RegisterNFInstance PUTs the profile on the AUSF's own instance ID (3GPP TS 29.510 clause 5.2.2.2.2) until it
// succeeds or ctx is done. Only the startup call may pass applyOAuth2: it writes OAuth2Required unsynchronized.
func (s *nnrfService) RegisterNFInstance(ctx context.Context, applyOAuth2 bool) error {
	ausfContext := s.consumer.Context()
	client := s.getNFManagementClient(ausfContext.NrfUri)
	if client == nil {
		return openapi.ReportError("nrf not found")
	}

	nfProfile, err := s.buildNfProfile(ausfContext)
	if err != nil {
		return fmt.Errorf("RegisterNFInstance buildNfProfile(): %w", err)
	}

	var res *Nnrf_NFManagement.RegisterNFInstanceResponse
	registerNFInstanceRequest := &Nnrf_NFManagement.RegisterNFInstanceRequest{
		NfInstanceID: &ausfContext.NfId,
		RequestBody:  &nfProfile,
	}
	for ctx.Err() == nil {
		res, err = client.NFInstanceIDDocumentApi.RegisterNFInstance(ctx, registerNFInstanceRequest)
		if err == nil && res != nil {
			if res.Nrf_NFMgmt_NFProfile == nil {
				return errors.New("invalid NFRegister response: NFProfile is missing")
			}
			return s.processRegisterResponse(ausfContext, *res.Nrf_NFMgmt_NFProfile, applyOAuth2)
		}
		logger.ConsumerLog.Errorf("AUSF register to NRF Error[%v]", err)
		select {
		case <-ctx.Done():
		case <-time.After(registerRetryInterval):
		}
	}
	return fmt.Errorf("NFRegister aborted: %w (last error: %v)", ctx.Err(), err)
}

// processRegisterResponse validates the NRF registration response,
// applies OAuth settings only when requested, and updates the heartbeat
// interval only after validation and OAuth initialization succeed.
func (s *nnrfService) processRegisterResponse(
	ausfContext *ausf_context.AUSFContext,
	nf models.Nrf_NFMgmt_NFProfile,
	applyOAuth2 bool,
) error {
	// Validate the returned profile before applying registration state.
	// Otherwise, an empty profile could be mistaken for OAuth being disabled.
	if nf.NfInstanceId == "" {
		return errors.New("invalid NFRegister response: nfInstanceId is missing")
	}
	if !strings.EqualFold(nf.NfInstanceId, ausfContext.NfId) {
		return errors.New("invalid NFRegister response: nfInstanceId does not match AUSF")
	}
	if nf.NfType != models.Nrf_NFMgmt_NFType_AUSF {
		return errors.New("invalid NFRegister response: nfType must be AUSF")
	}
	// NFStatus is extensible in TS 29.510; do not reject future nonempty values.
	if strings.TrimSpace(string(nf.NfStatus)) == "" {
		return errors.New("invalid NFRegister response: nfStatus is empty")
	}

	// Keep the legacy OAuth-disabled default when the setting is absent.
	// Reject an explicitly supplied value unless it is boolean.
	oauth2 := false
	if customInfo, ok := nf.CustomInfo.(map[string]interface{}); ok {
		if value, present := customInfo["oauth2"]; present {
			var isBool bool
			oauth2, isBool = value.(bool)
			if !isBool {
				return errors.New("invalid NFRegister response: customInfo.oauth2 must be boolean")
			}
			logger.MainLog.Infoln("OAuth2 setting receive from NRF:", oauth2)
		}
	}
	if applyOAuth2 {
		if oauth2 {
			if err := openapi.ValidateOAuthTLS(string(ausfContext.UriScheme), ausfContext.NrfUri); err != nil {
				return err
			}
		}
		if err := ausfContext.SetOAuth2Required(oauth2); err != nil {
			return err
		}
	} else if oauth2 != ausfContext.OAuth2Required {
		logger.ConsumerLog.Warnf("NRF OAuth2 setting changed to %v, restart AUSF to apply it", oauth2)
	}
	s.heartbeatTimer = nf.HeartBeatTimer
	return nil
}

// SendUpdateNFInstance sends an NFUpdate PATCH to the NRF, honoring ctx. The
// raw err comes back alongside any ProblemDetails so callers can read its
// GenericOpenAPIError status.
func (s *nnrfService) SendUpdateNFInstance(ctx context.Context, patchItems []models.PatchItem) (
	nf models.Nrf_NFMgmt_NFProfile, problemDetails *models.ProblemDetails, err error,
) {
	ausfContext := s.consumer.Context()
	tokCtx, pd, err := ausfContext.GetTokenCtxForNRF(
		models.Nrf_NFMgmt_ServiceName_NNRF_NFM,
	)
	if err != nil {
		return nf, pd, err
	}
	// GetTokenCtx takes no parent, so the token request stays uncancellable;
	// transplanting the token lets at least the PATCH honor ctx.
	if tok := tokCtx.Value(openapi.ContextOAuth2); tok != nil {
		ctx = context.WithValue(ctx, openapi.ContextOAuth2, tok)
	}

	client := s.getNFManagementClient(ausfContext.NrfUri)
	if client == nil {
		return nf, nil, openapi.ReportError("nrf not found")
	}

	request := &Nnrf_NFManagement.UpdateNFInstanceRequest{
		NfInstanceID: &ausfContext.NfId,
		RequestBody:  patchItems,
	}

	res, err := client.NFInstanceIDDocumentApi.UpdateNFInstance(ctx, request)
	if err != nil {
		var apiErr openapi.GenericOpenAPIError
		if errors.As(err, &apiErr) {
			if updateErr, okModel := apiErr.Model().(Nnrf_NFManagement.UpdateNFInstanceError); okModel {
				return nf, updateErr.ProblemDetails, err
			}
		}
		return nf, nil, err
	}
	if res == nil {
		return nf, nil, openapi.ReportError("empty NFUpdate response")
	}
	if res.Nrf_NFMgmt_NFProfile != nil {
		nf = *res.Nrf_NFMgmt_NFProfile
	}
	return nf, nil, nil
}

func (s *nnrfService) buildNfProfile(ausfContext *ausf_context.AUSFContext) (
	profile models.Nrf_NFMgmt_NFProfile, err error,
) {
	profile.NfInstanceId = ausfContext.NfId
	profile.NfType = models.Nrf_NFMgmt_NFType_AUSF
	profile.NfStatus = models.Nrf_NFMgmt_NFStatus_REGISTERED
	addr := serviceuri.NewAddressing(ausfContext.RegisterIPv4)
	profile.Fqdn = addr.FQDN
	profile.Ipv4Addresses = addr.IPv4Addresses
	profile.Ipv6Addresses = addr.IPv6Addresses
	services := []models.Nrf_NFMgmt_NFService{}
	for _, nfService := range ausfContext.NfService {
		allowed, known := ausf_context.AllowedNfTypesForService(nfService.ServiceName)
		if !known {
			return profile, fmt.Errorf("no AllowedNfTypes policy for service %q", nfService.ServiceName)
		}
		nfService.AllowedNfTypes = allowed
		services = append(services, nfService)
	}
	if len(services) > 0 {
		profile.NfServices = services
	}
	profile.AusfInfo = &models.Nrf_NFMgmt_AusfInfo{
		// Todo
		// SupiRanges: &[]models.Nrf_NFMgmt_SupiRange{
		// 	{
		// 		//from TS 29.510 6.1.6.2.9 example2
		//		//no need to set supirange in this moment 2019/10/4
		// 		Start:   "123456789040000",
		// 		End:     "123456789059999",
		// 		Pattern: "^imsi-12345678904[0-9]{4}$",
		// 	},
		// },
	}
	return profile, nil
}

func (s *nnrfService) GetUdmUrl(nrfUri string) (string, error) {
	targetNfType := models.Nrf_NFMgmt_NFType_UDM
	requestNfType := models.Nrf_NFMgmt_NFType_AUSF
	nfDiscoverParam := Nnrf_NFDiscovery.SearchNFInstancesRequest{
		RequesterNfType: &requestNfType,
		TargetNfType:    &targetNfType,
		ServiceNames:    []models.Nrf_NFMgmt_ServiceName{models.Nrf_NFMgmt_ServiceName_NUDM_UEAU},
	}
	res, err := s.SendSearchNFInstances(
		nrfUri,
		models.Nrf_NFMgmt_NFType_UDM,
		models.Nrf_NFMgmt_NFType_AUSF,
		nfDiscoverParam,
	)
	if err != nil {
		return "", err
	}

	// NFs that still register a full URL as apiPrefix remain reachable.
	_, udmUrl, err := serviceuri.ResolveFromSearchResult(res.NfInstances, models.Nrf_NFMgmt_ServiceName_NUDM_UEAU,
		serviceuri.Options{AllowLegacyAbsoluteAPIPrefix: true})
	if err != nil {
		return "", err
	}
	return udmUrl, nil
}

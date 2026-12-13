package vultr

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"
	"sync/atomic"
	"time"

	"github.com/go-acme/lego/v4/challenge"
	legovultr "github.com/go-acme/lego/v4/providers/dns/vultr"
	"github.com/vultr/govultr/v3"
	"golang.org/x/oauth2"

	"github.com/gosuda/portal-tunnel/v2/portal/acme/internal/dnsrecord"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

var (
	errVultrProviderIsNil    = errors.New("vultr provider is nil")
	errVultrAPIKeyIsRequired = errors.New("vultr api key is required")
	errVultrClientIsNil      = errors.New("vultr client is nil")
)

const (
	defaultRecordTTL = 60
	defaultTimeout   = 30 * time.Second
)

type Provider struct {
	apiKey string

	zones        *utils.Snapshot[map[string]string]
	accountZones atomic.Pointer[map[string]struct{}]
}

func New(apiKey string) *Provider {
	return &Provider{
		apiKey: strings.TrimSpace(apiKey),
		zones:  dnsrecord.NewZoneCache(),
	}
}

func (p *Provider) Name() string {
	return "vultr"
}

func (p *Provider) ChallengeProvider(ctx context.Context) (challenge.Provider, error) {
	if p == nil {
		return nil, errVultrProviderIsNil
	}
	if p.apiKey == "" {
		return nil, errVultrAPIKeyIsRequired
	}

	cfg := legovultr.NewDefaultConfig()
	httpClient := legovultr.OAuthStaticAccessToken(cfg.HTTPClient, p.apiKey)
	httpClient.Timeout = cfg.HTTPTimeout
	client := govultr.NewClient(httpClient)
	return dnsrecord.NewChallengeProvider(ctx, cfg.PropagationTimeout, cfg.PollingInterval,
		func(ctx context.Context, fqdn, value string) (dnsrecord.Cleanup, error) {
			zone, err := p.findZone(ctx, client, fqdn)
			if err != nil {
				return nil, err
			}
			return presentChallenge(ctx, client, zone, fqdn, value, cfg.TTL)
		}), nil
}

func presentChallenge(ctx context.Context, client *govultr.Client, zone, fqdn, value string, ttl int) (dnsrecord.Cleanup, error) {
	name, err := dnsrecord.RelativeName("vultr", fqdn, zone)
	if err != nil {
		return nil, err
	}
	existing, err := listRecords(ctx, client, zone, fqdn, "TXT")
	if err != nil {
		return nil, err
	}
	for _, rec := range existing {
		if dnsrecord.TXTContent(rec.Data) == value {
			return nil, nil
		}
	}
	var recordID string
	cleanup := func(ctx context.Context) error {
		records, err := listRecords(ctx, client, zone, fqdn, "TXT")
		if err != nil {
			return err
		}
		for _, rec := range records {
			if dnsrecord.TXTContent(rec.Data) != value || (recordID != "" && rec.ID != recordID) {
				continue
			}
			if err := client.DomainRecord.Delete(ctx, zone, rec.ID); err != nil {
				return err
			}
		}
		return nil
	}
	priority := 0
	rec, _, err := client.DomainRecord.Create(ctx, zone, &govultr.DomainRecordCreateReq{
		Name: name, Type: "TXT", Data: `"` + value + `"`, TTL: ttl, Priority: &priority,
	})
	if rec != nil {
		recordID = rec.ID
	}
	if ctx.Err() != nil {
		return cleanup, ctx.Err()
	}
	return cleanup, err
}

func (p *Provider) EnsureAddressRecords(ctx context.Context, baseDomain, publicIP string) error {
	if p == nil {
		return errVultrProviderIsNil
	}
	return dnsrecord.EnsureApexWildcardRecords(baseDomain, publicIP, func(normalizedBaseDomain string) (func(string, string, string) error, error) {
		client, zone, err := p.clientAndZone(ctx, normalizedBaseDomain)
		if err != nil {
			return nil, err
		}
		return func(recordName, recordType, canonicalIP string) error {
			return ensureRecord(ctx, client, zone, recordName, recordType, canonicalIP)
		}, nil
	})
}

func (p *Provider) EnsureAddressRecord(ctx context.Context, name, publicIP string) error {
	if p == nil {
		return errVultrProviderIsNil
	}
	name, recordType, publicIP, err := dnsrecord.AddressRecordInputs(name, publicIP)
	if err != nil {
		return err
	}

	client, zone, err := p.clientAndZone(ctx, name)
	if err != nil {
		return err
	}
	if err := ensureRecord(ctx, client, zone, name, recordType, publicIP); err != nil {
		return fmt.Errorf("upsert vultr %s record %s: %w", recordType, name, err)
	}
	return nil
}

func (p *Provider) DeleteAddressRecords(ctx context.Context, name string) error {
	if p == nil {
		return errVultrProviderIsNil
	}
	name, err := dnsrecord.RecordName(name)
	if err != nil {
		return err
	}

	client, zone, err := p.clientAndZone(ctx, name)
	if err != nil {
		return err
	}
	var deleteErr error
	for _, recordType := range []string{"A", "AAAA"} {
		if err := deleteRecords(ctx, client, zone, name, recordType, ""); err != nil {
			deleteErr = errors.Join(deleteErr, fmt.Errorf("delete vultr %s record %s: %w", recordType, name, err))
		}
	}
	return deleteErr
}

func (p *Provider) EnsureTXTRecord(ctx context.Context, name, value string) error {
	if p == nil {
		return errVultrProviderIsNil
	}
	name, value, err := dnsrecord.TXTInputs(name, value)
	if err != nil {
		return err
	}

	client, zone, err := p.clientAndZone(ctx, name)
	if err != nil {
		return err
	}
	if err := ensureTXTRecord(ctx, client, zone, name, value); err != nil {
		return fmt.Errorf("upsert vultr TXT record %s: %w", name, err)
	}
	return nil
}

func (p *Provider) DeleteTXTRecords(ctx context.Context, name, matchPrefix string) error {
	if p == nil {
		return errVultrProviderIsNil
	}
	name, matchPrefix, err := dnsrecord.TXTPrefixInputs(name, matchPrefix)
	if err != nil {
		return err
	}

	client, zone, err := p.clientAndZone(ctx, name)
	if err != nil {
		return err
	}
	if err := deleteRecords(ctx, client, zone, name, "TXT", matchPrefix); err != nil {
		return fmt.Errorf("delete vultr TXT records %s: %w", name, err)
	}
	return nil
}

func (p *Provider) EnsureDNSSEC(ctx context.Context, baseDomain string) (state, dsRecord, message string, err error) {
	if p == nil {
		return "", "", "", errVultrProviderIsNil
	}
	baseDomain, err = dnsrecord.BaseDomain(baseDomain)
	if err != nil {
		return "", "", "", err
	}

	client, err := p.newClient(ctx)
	if err != nil {
		return "", "", "", err
	}
	zone, err := p.findZone(ctx, client, baseDomain)
	if err != nil {
		return "", "", "", err
	}
	return refreshEnsureDNSSECState(ctx, client, zone)
}

func refreshEnsureDNSSECState(ctx context.Context, client *govultr.Client, zone string) (state, dsRecord, message string, err error) {
	domain, _, err := client.Domain.Get(ctx, zone)
	if err != nil {
		return "", "", "", fmt.Errorf("get vultr domain %s: %w", zone, err)
	}
	if domain != nil {
		state = strings.TrimSpace(domain.DNSSec)
	}
	if state, err = activateEnsureDNSSEC(ctx, client, zone, state); err != nil {
		return "", "", "", err
	}

	records, _, err := client.Domain.GetDNSSec(ctx, zone)
	if err != nil {
		return "", "", "", fmt.Errorf("get vultr dnssec records: %w", err)
	}
	dsRecord = preferredDSRecord(records)
	if dsRecord != "" {
		message = "publish the DS record at the registrar after Vultr zone signing is enabled"
	} else if strings.EqualFold(state, "enabled") {
		message = "wait for the active Vultr DS record before updating the registrar"
	}
	return state, dsRecord, message, nil
}

func activateEnsureDNSSEC(ctx context.Context, client *govultr.Client, zone, state string) (string, error) {
	if strings.EqualFold(state, "enabled") {
		return state, nil
	}
	if err := client.Domain.Update(ctx, zone, "enabled"); err != nil {
		return "", fmt.Errorf("enable vultr dnssec: %w", err)
	}
	domain, _, err := client.Domain.Get(ctx, zone)
	if err != nil {
		return "", fmt.Errorf("refresh vultr domain %s: %w", zone, err)
	}
	state = "enabled"
	if domain != nil && strings.TrimSpace(domain.DNSSec) != "" {
		state = strings.TrimSpace(domain.DNSSec)
	}
	return state, nil
}

func (p *Provider) clientAndZone(ctx context.Context, domain string) (*govultr.Client, string, error) {
	client, err := p.newClient(ctx)
	if err != nil {
		return nil, "", err
	}
	zone, err := p.findZone(ctx, client, domain)
	if err != nil {
		return nil, "", err
	}
	return client, zone, nil
}

func (p *Provider) newClient(ctx context.Context) (*govultr.Client, error) {
	if p == nil {
		return nil, errVultrProviderIsNil
	}
	if p.apiKey == "" {
		return nil, errVultrAPIKeyIsRequired
	}
	ctx = context.WithValue(ctx, oauth2.HTTPClient, utils.NewHTTPClient(utils.WithHTTPTimeout(defaultTimeout)))
	return govultr.NewClient(oauth2.NewClient(ctx, oauth2.StaticTokenSource(&oauth2.Token{AccessToken: p.apiKey}))), nil
}

func (p *Provider) findZone(ctx context.Context, client *govultr.Client, domain string) (string, error) {
	if client == nil {
		return "", errVultrClientIsNil
	}
	domain = utils.NormalizeHostname(domain)
	candidates := utils.DomainCandidates(domain)
	if listed := p.accountZones.Load(); listed != nil {
		for _, candidate := range candidates {
			if _, ok := (*listed)[candidate]; ok {
				return candidate, nil
			}
		}
	} else if zone := p.zones.Load()[domain]; zone != "" {
		return zone, nil
	}
	candidateSet := make(map[string]struct{}, len(candidates))
	for _, candidate := range candidates {
		candidateSet[candidate] = struct{}{}
	}
	return searchFindZonePages(ctx, p, client, candidateSet, domain)
}

func searchFindZonePages(ctx context.Context, p *Provider, client *govultr.Client, candidateSet map[string]struct{}, domain string) (string, error) {
	listOptions := &govultr.ListOptions{PerPage: 100}
	listed := make(map[string]struct{})
	var best string
	for {
		domains, meta, _, err := client.Domain.List(ctx, listOptions)
		if err != nil {
			return "", fmt.Errorf("list vultr domains: %w", err)
		}
		for _, item := range domains {
			if zone := utils.NormalizeBaseDomain(item.Domain); zone != "" {
				listed[zone] = struct{}{}
				if _, ok := candidateSet[zone]; ok && len(zone) > len(best) {
					best = zone
				}
			}
		}
		if meta == nil || meta.Links == nil || meta.Links.Next == "" {
			break
		}
		listOptions.Cursor = meta.Links.Next
	}
	if len(listed) > 0 {
		p.accountZones.Store(&listed)
		p.zones.UpdateCopy(func(cached *map[string]string) {
			next := make(map[string]string, len(listed))
			if *cached != nil {
				maps.Copy(next, *cached)
			}
			for zone := range listed {
				next[zone] = zone
			}
			*cached = next
		})
	}
	if best != "" {
		return best, nil
	}
	return "", fmt.Errorf("no vultr domain found for %s", domain)
}

func ensureRecord(ctx context.Context, client *govultr.Client, zone, fqdn, recordType, data string) error {
	recordName, existing, err := loadEnsureRecord(ctx, client, zone, fqdn, recordType)
	if err != nil {
		return err
	}
	if hasRecordDataVultr(existing, data) {
		return nil
	}
	if len(existing) > 0 {
		updateName := recordName
		return client.DomainRecord.Update(ctx, zone, existing[0].ID, &govultr.DomainRecordUpdateReq{
			Name: &updateName,
			Type: recordType,
			Data: data,
			TTL:  defaultRecordTTL,
		})
	}
	if _, _, err := client.DomainRecord.Create(ctx, zone, &govultr.DomainRecordCreateReq{
		Name: recordName,
		Type: recordType,
		Data: data,
		TTL:  defaultRecordTTL,
	}); err != nil {
		return err
	}
	return nil
}

func loadEnsureRecord(ctx context.Context, client *govultr.Client, zone, fqdn, recordType string) (string, []govultr.DomainRecord, error) {
	recordName, err := dnsrecord.RelativeName("vultr", fqdn, zone)
	if err != nil {
		return "", nil, err
	}
	existing, err := listRecords(ctx, client, zone, fqdn, recordType)
	if err != nil {
		return "", nil, err
	}
	return recordName, existing, nil
}

func hasRecordDataVultr(existing []govultr.DomainRecord, data string) bool {
	for _, record := range existing {
		if strings.TrimSpace(record.Data) == data {
			return true
		}
	}
	return false
}

func ensureTXTRecord(ctx context.Context, client *govultr.Client, zone, fqdn, value string) error {
	recordName, err := dnsrecord.RelativeName("vultr", fqdn, zone)
	if err != nil {
		return err
	}
	existing, err := listRecords(ctx, client, zone, fqdn, "TXT")
	if err != nil {
		return err
	}
	for _, record := range existing {
		if dnsrecord.TXTContent(record.Data) == value {
			return nil
		}
	}

	_, _, err = client.DomainRecord.Create(ctx, zone, &govultr.DomainRecordCreateReq{
		Name: recordName,
		Type: "TXT",
		Data: value,
		TTL:  defaultRecordTTL,
	})
	return err
}

func deleteRecords(ctx context.Context, client *govultr.Client, zone, fqdn, recordType, matchPrefix string) error {
	existing, err := listRecords(ctx, client, zone, fqdn, recordType)
	if err != nil {
		return err
	}
	for _, record := range existing {
		if matchPrefix != "" && !strings.HasPrefix(dnsrecord.TXTContent(record.Data), matchPrefix) {
			continue
		}
		if err := client.DomainRecord.Delete(ctx, zone, record.ID); err != nil {
			return err
		}
	}
	return nil
}

func listRecords(ctx context.Context, client *govultr.Client, zone, fqdn, recordType string) ([]govultr.DomainRecord, error) {
	if client == nil {
		return nil, errVultrClientIsNil
	}
	recordName, err := dnsrecord.RelativeName("vultr", fqdn, zone)
	if err != nil {
		return nil, err
	}
	recordType = strings.ToUpper(strings.TrimSpace(recordType))
	listOptions := &govultr.ListOptions{PerPage: 100}
	want := listRecordsFilterVultr{recordType: recordType, recordName: recordName, fqdn: fqdn, zone: zone}

	var filtered []govultr.DomainRecord
	for {
		records, meta, _, err := client.DomainRecord.List(ctx, zone, listOptions)
		if err != nil {
			return nil, err
		}
		filtered = appendListRecordsVultr(filtered, records, want)
		if meta == nil || meta.Links == nil || meta.Links.Next == "" {
			break
		}
		listOptions.Cursor = meta.Links.Next
	}
	return filtered, nil
}

type listRecordsFilterVultr struct {
	recordType string
	recordName string
	fqdn       string
	zone       string
}

func appendListRecordsVultr(filtered, records []govultr.DomainRecord, want listRecordsFilterVultr) []govultr.DomainRecord {
	for _, record := range records {
		if !strings.EqualFold(strings.TrimSpace(record.Type), want.recordType) || !dnsrecord.NameMatches(record.Name, want.recordName, want.fqdn, want.zone) {
			continue
		}
		filtered = append(filtered, record)
	}
	return filtered
}

func preferredDSRecord(records []string) string {
	candidates := make(map[string]string, len(records))
	first := ""
	for _, raw := range records {
		ds := normalizeDSRecord(raw)
		if ds == "" {
			continue
		}
		first = cmp.Or(first, ds)
		fields := strings.Fields(ds)
		if len(fields) < 4 {
			continue
		}
		candidates[fields[2]] = ds
	}
	for _, digestType := range []string{"2", "4", "1"} {
		if record := candidates[digestType]; record != "" {
			return record
		}
	}
	return first
}

func normalizeDSRecord(raw string) string {
	fields := strings.Fields(strings.TrimSpace(raw))
	for i, field := range fields {
		if strings.EqualFold(field, "DS") && len(fields) >= i+5 {
			return strings.Join(fields[i+1:i+5], " ")
		}
	}
	if len(fields) == 4 {
		return strings.Join(fields, " ")
	}
	return ""
}

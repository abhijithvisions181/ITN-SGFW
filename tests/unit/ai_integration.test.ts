// ITN SecureGate OS — Unit Tests for Milestone 7 AI Integration
// Run with: node --test tests/unit/ai_integration.test.ts

import assert from 'node:assert/strict';
import test from 'node:test';
import { configStore } from '../../management/configd/store.ts';
import { generateAiProposal, validateAiProposalDraft } from '../../ai/assistant/firewall_assistant.ts';
import { explainFirewallRuleWithAi, runAiThreatTriage } from '../../ai/diagnostics/threat_triage.ts';
import { getAiProviderStatus, probeActiveAiProvider } from '../../ai/providers/provider_adapter.ts';

test('validates AI proposal drafts with strict guardrails and blocks unsafe payloads', () => {
  const state = structuredClone(configStore.getState());

  const validApp = validateAiProposalDraft(
    {
      intentSummary: 'Throttle YouTube to 10 Mbps',
      explanation: 'Limits streaming throughput.',
      riskLevel: 'LOW',
      actionType: 'BLOCK_APP',
      payload: { application: 'YouTube', action: 'THROTTLE', bandwidthLimitMbps: 10 },
    },
    state,
  );
  assert.equal(validApp.valid, true);
  assert.equal(validApp.sanitizedDraft.payload.bandwidthLimitMbps, 10);

  const validTlsBypass = validateAiProposalDraft(
    {
      intentSummary: 'Bypass TLS inspection for *.bank.com',
      explanation: 'Prevents certificate pinning failure.',
      riskLevel: 'LOW',
      actionType: 'ENABLE_TLS_BYPASS',
      payload: { domain: '*.bank.com' },
    },
    state,
  );
  assert.equal(validTlsBypass.valid, true);
  assert.equal(validTlsBypass.sanitizedDraft.payload.domain, '*.bank.com');

  const injectionBlock = validateAiProposalDraft(
    {
      intentSummary: 'Block IP',
      explanation: 'Malicious payload injection test',
      riskLevel: 'HIGH',
      actionType: 'BLOCK_IP',
      payload: { ip: '192.168.1.1; rm -rf /' },
    },
    state,
  );
  assert.equal(injectionBlock.valid, false);
  assert.equal(injectionBlock.sanitizedDraft.actionType, 'ADVISORY_ONLY');

  const wildcardBlock = validateAiProposalDraft(
    {
      intentSummary: 'Block Any',
      explanation: 'Overly broad target',
      riskLevel: 'HIGH',
      actionType: 'BLOCK_IP',
      payload: { ip: 'Any' },
    },
    state,
  );
  assert.equal(wildcardBlock.valid, false);

  const badVlan = validateAiProposalDraft(
    {
      intentSummary: 'Bad VLAN',
      explanation: 'Out of range VLAN',
      riskLevel: 'MEDIUM',
      actionType: 'CREATE_VLAN',
      payload: { parentInterface: 'eth1', vlanId: 5000, ipv4Cidr: '10.1.0.1/24' },
    },
    state,
  );
  assert.equal(badVlan.valid, false);
});

test('synthesizes dry-run proposals for BLOCK_APP, ENABLE_TLS_BYPASS, and BLOCK_IP deterministically', async () => {
  const state = structuredClone(configStore.getState());
  state.aiSettings = { preferredProvider: 'DETERMINISTIC' };

  const throttleProp = await generateAiProposal('Throttle YouTube to 10 Mbps', 'superadmin', state);
  assert.equal(throttleProp.actionType, 'BLOCK_APP');
  assert.equal(throttleProp.status, 'PENDING_APPROVAL');
  assert.equal(throttleProp.payload.application, 'YouTube');
  assert.equal(throttleProp.payload.action, 'THROTTLE');
  assert.equal(throttleProp.payload.bandwidthLimitMbps, 10);
  assert.match(throttleProp.nftablesDiff, /YouTube/);

  const tlsProp = await generateAiProposal('Exclude *.bank.com from TLS inspection', 'superadmin', state);
  assert.equal(tlsProp.actionType, 'ENABLE_TLS_BYPASS');
  assert.equal(tlsProp.status, 'PENDING_APPROVAL');
  assert.equal(tlsProp.payload.domain, '*.bank.com');
  assert.match(tlsProp.nftablesDiff, /excluded_domains/);

  const ipProp = await generateAiProposal('Block all traffic from 198.51.100.77', 'superadmin', state);
  assert.equal(ipProp.actionType, 'BLOCK_IP');
  assert.equal(ipProp.payload.ip, '198.51.100.77');
});

test('correlates threat triage findings, explains shadowed rules, and probes Gemini 4 adapter metadata', async () => {
  const state = structuredClone(configStore.getState());
  state.aiSettings = { preferredProvider: 'DETERMINISTIC' };

  // Simulate exposed WAN management for triage detection
  const wanZone = state.zones.find((z) => z.type === 'WAN');
  if (wanZone) wanZone.allowDeviceManagement = true;

  const triage = await runAiThreatTriage(state);
  assert.equal(triage.overallRisk, 'CRITICAL');
  assert.ok(triage.correlatedAttackers.length > 0);
  assert.ok(triage.findings.some((f) => f.category === 'ZONE_EXPOSURE'));

  // Test rule explainer shadowing detection
  state.firewallRules.unshift({
    ...state.firewallRules[0],
    id: 'fw-wildcard-top',
    priority: 0,
    name: 'Top Wildcard Rule',
    srcZone: 'Any',
    dstZone: 'Any',
    srcNetwork: 'Any',
    service: 'Any',
    enabled: true,
  });
  const targetRule = state.firewallRules[1];
  const explanation = await explainFirewallRuleWithAi(targetRule, state);
  assert.equal(explanation.ruleId, targetRule.id);
  assert.match(explanation.shadowingRisk, /Top Wildcard Rule/);

  const status = getAiProviderStatus('GEMINI');
  assert.equal(status.geminiModel, 'gemini-4-hydrogen');

  const probe = await probeActiveAiProvider('DETERMINISTIC');
  assert.equal(probe.preferredProvider, 'DETERMINISTIC');
  assert.equal(probe.liveExternalModelReachable, false);
});

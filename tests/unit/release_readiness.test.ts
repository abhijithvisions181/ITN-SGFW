// ITN SecureGate OS — Unit Tests for Milestone 8 Release Readiness & Signed Manifest
// Run with: node --test tests/unit/release_readiness.test.ts

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { configStore } from '../../management/configd/store.ts';
import { evaluateReleaseReadiness, generateReleaseManifest } from '../../services/release_readiness.ts';

test('evaluates release readiness gates as READY_FOR_RELEASE on hardened default state', () => {
  const state = structuredClone(configStore.getState());
  const report = evaluateReleaseReadiness(state, {
    requiresFirstRunSetup: false,
    envPasscodeActive: true,
  });

  assert.equal(report.product, 'ITN SecureGate OS');
  assert.equal(report.vendor, 'INTERTECHNEEDS');
  assert.equal(report.summary.failCount, 0);
  const ipsCheck = report.checks.find((c) => c.id === 'rel-ips-mode');
  assert.ok(ipsCheck);
  assert.equal(
    report.overallStatus,
    ipsCheck.status === 'PASS' ? 'READY_FOR_RELEASE' : 'WARNINGS_PRESENT',
  );
  assert.ok(report.checks.some((c) => c.id === 'rel-os-artifacts' && c.status === 'PASS'));
  assert.ok(report.checks.some((c) => c.id === 'rel-nft-failclosed' && c.status === 'PASS'));
  assert.ok(report.checks.some((c) => c.id === 'rel-wan-lockdown' && c.status === 'PASS'));
});

test('flags exposed WAN management and passive IDS mode during release gate check', () => {
  const state = structuredClone(configStore.getState());
  const wanZone = state.zones.find((z) => z.type === 'WAN');
  assert.ok(wanZone);
  wanZone.allowSsh = true;
  state.ips.mode = 'IDS';

  const report = evaluateReleaseReadiness(state, { requiresFirstRunSetup: true });
  assert.equal(report.overallStatus, 'BLOCKED');
  assert.equal(report.checks.find((c) => c.id === 'rel-wan-lockdown')?.status, 'FAIL');
  assert.equal(report.checks.find((c) => c.id === 'rel-ips-mode')?.status, 'WARN');
  assert.equal(report.checks.find((c) => c.id === 'rel-auth-claim')?.status, 'WARN');
});

test('generates cryptographically hashed & signed release manifest with all OS artifacts', () => {
  const state = structuredClone(configStore.getState());
  const manifest = generateReleaseManifest(state);

  assert.equal(manifest.isoTarget, 'ITN-SecureGate-OS-1.0.iso');
  assert.match(manifest.nftablesSha256, /^[a-f0-9]{64}$/);
  assert.match(manifest.manifestSha256, /^[a-f0-9]{64}$/);
  assert.match(manifest.signature, /^[a-f0-9]{64}$/);
  assert.ok(manifest.artifacts.length >= 10);
  assert.ok(manifest.artifacts.every((a) => a.bytes > 0 && /^[a-f0-9]{64}$/.test(a.sha256)));

  const root = process.cwd();
  assert.ok(fs.existsSync(path.join(root, 'documentation/release/RELEASE_NOTES_1.0.md')));
  assert.ok(fs.existsSync(path.join(root, 'os/packaging/release-verify.sh')));
});

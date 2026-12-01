import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import express, { type NextFunction, type Request, type Response } from 'express';
import { createServer as createViteServer } from 'vite';
import { parseEml } from './server/engine/emlParser';
import {
  applyPostLlmGuardrails,
  computeCampaignFingerprint,
  evaluateDeterministicSignals,
} from './server/engine/deterministicScorer';
import { runGeminiPhishingTriage } from './server/services/geminiTriage';
import { PhishGuardStore } from './server/store/db';
import type { Campaign, Report, Tenant, Verdict } from './src/shared/types';

const PORT = 3000;
const store = new PhishGuardStore();

interface TenantRequest extends Request {
  tenant?: Tenant;
}

function requireTenant(req: TenantRequest, res: Response, next: NextFunction): void {
  const tenantId = req.header('X-Tenant-ID');
  if (!tenantId) {
    res.status(401).json({ error: 'Missing X-Tenant-ID header.' });
    return;
  }
  const tenant = store.getTenant(tenantId);
  if (!tenant) {
    res.status(404).json({ error: 'Tenant workspace not found.' });
    return;
  }
  req.tenant = tenant;
  next();
}

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '2mb' }));

  const api = express.Router();

  api.get('/health', (_req, res) => {
    res.json({ status: 'ok', service: 'phishguard-ai' });
  });

  api.get('/tenants', (_req, res) => {
    res.json({ tenants: store.listTenants() });
  });

  api.get('/tenants/me', requireTenant, (req: TenantRequest, res) => {
    res.json({ tenant: req.tenant });
  });

  api.patch('/tenants/me', requireTenant, (req: TenantRequest, res) => {
    const tenant = req.tenant!;
    const body = req.body ?? {};
    const patch: Partial<Tenant> = {};

    if (typeof body.name === 'string' && body.name.trim()) {
      patch.name = body.name.trim();
    }
    if (body.dataRegion === 'eu' || body.dataRegion === 'us') {
      patch.dataRegion = body.dataRegion;
    }
    if (typeof body.retentionDays === 'number' && body.retentionDays >= 7 && body.retentionDays <= 3650) {
      patch.retentionDays = Math.round(body.retentionDays);
    }
    if (Array.isArray(body.ownedDomains)) {
      patch.ownedDomains = body.ownedDomains
        .map((d: unknown) => String(d).trim().toLowerCase())
        .filter(Boolean);
    }
    if (Array.isArray(body.vipWatchlist)) {
      patch.vipWatchlist = body.vipWatchlist
        .filter((v: unknown): v is Record<string, unknown> => Boolean(v && typeof v === 'object'))
        .map((v: Record<string, unknown>) => ({
          name: String(v.name ?? '').trim(),
          title: String(v.title ?? '').trim(),
          email: String(v.email ?? '').trim().toLowerCase(),
        }))
        .filter((v: { name: string; email: string }) => Boolean(v.name && v.email));
    }
    if (Array.isArray(body.simHeaders)) {
      patch.simHeaders = body.simHeaders.map((h: unknown) => String(h).trim()).filter(Boolean);
    }
    if (body.replyBranding && typeof body.replyBranding === 'object') {
      patch.replyBranding = {
        teamName: String(body.replyBranding.teamName ?? tenant.replyBranding.teamName).trim(),
        replyFromAddress: String(
          body.replyBranding.replyFromAddress ?? tenant.replyBranding.replyFromAddress
        ).trim(),
        footer: String(body.replyBranding.footer ?? tenant.replyBranding.footer).trim(),
      };
    }
    if (body.connectors && typeof body.connectors === 'object') {
      patch.connectors = {
        m365Enabled: Boolean(body.connectors.m365Enabled),
        m365SharedMailbox: String(body.connectors.m365SharedMailbox ?? '').trim(),
        googleEnabled: Boolean(body.connectors.googleEnabled),
        googleReportingAddress: String(body.connectors.googleReportingAddress ?? '').trim(),
      };
    }

    const updated = store.updateTenant(tenant.id, patch, 'Tenant Admin');
    res.json({ tenant: updated });
  });

  api.get('/usage', requireTenant, (req: TenantRequest, res) => {
    const tenant = req.tenant!;
    const usage = store.getMonthlyUsage(tenant.id);
    const analytics = store.getAnalytics(tenant.id);
    res.json({
      usage,
      monthlyReportLimit: tenant.monthlyReportLimit,
      planTier: tenant.planTier,
      softGraceLimit: Math.round(tenant.monthlyReportLimit * 1.2),
      deduplicationSavingsPct: analytics.deduplicationSavingsPct,
    });
  });

  api.get('/analytics', requireTenant, (req: TenantRequest, res) => {
    const analytics = store.getAnalytics(req.tenant!.id);
    res.json({ analytics });
  });

  api.get('/audit-logs', requireTenant, (req: TenantRequest, res) => {
    const logs = store.listAuditLogs(req.tenant!.id);
    res.json({ logs });
  });

  api.post('/compliance/purge-reporter', requireTenant, (req: TenantRequest, res) => {
    const reporterEmail = String(req.body?.reporterEmail ?? '').trim();
    if (!reporterEmail || !reporterEmail.includes('@')) {
      res.status(400).json({ error: 'Provide a valid reporter email address to purge.' });
      return;
    }
    const purgedCount = store.purgeReporterData(
      req.tenant!.id,
      reporterEmail,
      'Compliance Officer'
    );
    res.json({ purgedCount });
  });

  api.get('/campaigns', requireTenant, (req: TenantRequest, res) => {
    const status = typeof req.query.status === 'string' ? req.query.status : undefined;
    const verdict = typeof req.query.verdict === 'string' ? req.query.verdict : undefined;
    const q = typeof req.query.q === 'string' ? req.query.q : undefined;
    const campaigns = store.listCampaigns(req.tenant!.id, { status, verdict, q });
    res.json({ campaigns });
  });

  api.get('/campaigns/:id', requireTenant, (req: TenantRequest, res) => {
    const campaign = store.getCampaign(req.tenant!.id, req.params.id);
    if (!campaign) {
      res.status(404).json({ error: 'Campaign not found for this organization.' });
      return;
    }
    res.json({ campaign });
  });

  api.post('/campaigns/:id/approve', requireTenant, (req: TenantRequest, res) => {
    const validVerdicts: Verdict[] = ['phishing', 'suspicious', 'spam', 'benign', 'simulation'];
    const finalVerdict = req.body?.finalVerdict as Verdict;
    if (!validVerdicts.includes(finalVerdict)) {
      res.status(400).json({ error: 'Invalid final verdict selected.' });
      return;
    }
    const replySubject = String(req.body?.replySubject ?? '').trim();
    const replyBody = String(req.body?.replyBody ?? '').trim();
    const analystName = String(req.body?.analystName ?? 'SOC Analyst').trim();

    if (!replySubject || !replyBody) {
      res.status(400).json({ error: 'Employee feedback subject and message body are required.' });
      return;
    }

    const updated = store.approveCampaign(req.tenant!.id, req.params.id, {
      finalVerdict,
      replySubject,
      replyBody,
      analystName,
    });
    if (!updated) {
      res.status(404).json({ error: 'Campaign not found for this organization.' });
      return;
    }
    res.json({ campaign: updated });
  });

  api.post('/campaigns/:id/retriage', requireTenant, async (req: TenantRequest, res) => {
    const tenant = req.tenant!;
    const campaign = store.getCampaign(tenant.id, req.params.id);
    if (!campaign) {
      res.status(404).json({ error: 'Campaign not found for this organization.' });
      return;
    }

    try {
      const { output, modelUsed, tokensUsed } = await runGeminiPhishingTriage({
        tenant,
        subject: campaign.subject,
        scrubbedBody: campaign.emailPreview.scrubbedForAi,
        signals: campaign.technicalSignals,
      });
      const guarded = applyPostLlmGuardrails(campaign.technicalSignals, output);
      store.incrementUsage(tenant.id, { tokens: tokensUsed });
      store.updateCampaign(tenant.id, campaign.id, {
        aiVerdict: guarded.ai.verdict,
        riskScore: guarded.finalRiskScore,
        aiModelUsed: modelUsed,
        aiError: null,
        technicalSignals: guarded.signals,
        aiAnalysis: guarded.ai,
      });
      res.json({ campaign: store.getCampaign(tenant.id, campaign.id) });
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Gemini AI triage failed.';
      store.updateCampaign(tenant.id, campaign.id, { aiError: message });
      res.status(502).json({
        error: message,
        campaign: store.getCampaign(tenant.id, campaign.id),
      });
    }
  });

  api.post('/ingest/upload', requireTenant, async (req: TenantRequest, res) => {
    const tenant = req.tenant!;
    const reporterEmail = String(req.body?.reporterEmail ?? '').trim().toLowerCase();
    const rawEml = String(req.body?.rawEml ?? '').trim();

    if (!reporterEmail || !reporterEmail.includes('@')) {
      res.status(400).json({ error: 'Please provide a valid reporter email address.' });
      return;
    }
    if (!rawEml || rawEml.length < 20) {
      res.status(400).json({ error: 'Email content (.eml) is too short or empty.' });
      return;
    }

    // 1. Deterministic parsing & signal extraction (runs before LLM)
    const parsed = parseEml(rawEml, tenant.ownedDomains, tenant.simHeaders);
    const { signals, scrubbedText } = evaluateDeterministicSignals(parsed, tenant);
    const fingerprint = computeCampaignFingerprint(
      parsed.senderDomain,
      parsed.subject,
      parsed.urls.map((u) => u.unwrappedUrl)
    );

    // 2. Atomic monthly usage metering (soft +20% grace policy)
    const usage = store.incrementUsage(tenant.id, { reports: 1 });
    const softGraceLimit = Math.round(tenant.monthlyReportLimit * 1.2);
    const quotaWarning =
      usage.reportsIngested > tenant.monthlyReportLimit
        ? `Monthly limit (${tenant.monthlyReportLimit}) exceeded; operating in 20% grace buffer (${usage.reportsIngested}/${softGraceLimit}).`
        : null;

    // 3. Deduplicate into active open campaign if matching fingerprint exists
    const existing = store.findActiveCampaignByFingerprint(tenant.id, fingerprint);
    const now = new Date().toISOString();

    if (existing) {
      const report: Report = {
        id: crypto.randomUUID(),
        tenantId: tenant.id,
        campaignId: existing.id,
        reporterEmail,
        subject: parsed.subject,
        rawPurged: false,
        replySent: false,
        replySentAt: null,
        reportedAt: now,
      };
      store.addReport(report);
      store.addAuditLog({
        id: crypto.randomUUID(),
        tenantId: tenant.id,
        actor: reporterEmail,
        action: 'REPORT_INGESTED',
        details: {
          campaignId: existing.id,
          clusteredIntoExisting: true,
        },
        createdAt: now,
      });

      res.status(201).json({
        report,
        campaign: store.getCampaign(tenant.id, existing.id),
        clusteredIntoExisting: true,
        usage,
        quotaWarning,
      });
      return;
    }

    // 4. Create new Campaign and invoke Gemini AI triage + deterministic guardrails
    const newCampaignId = crypto.randomUUID();
    const baseCampaign: Campaign = {
      id: newCampaignId,
      tenantId: tenant.id,
      fingerprint,
      subject: parsed.subject,
      senderDomain: parsed.senderDomain,
      senderEmail: parsed.fromEmail,
      status: 'needs_review',
      aiVerdict: null,
      finalVerdict: null,
      riskScore: signals.deterministicScore,
      aiModelUsed: null,
      aiError: null,
      technicalSignals: signals,
      aiAnalysis: null,
      emailPreview: {
        rawHeaders: parsed.rawHeaders,
        plainText: parsed.plainText,
        sanitizedHtmlText: parsed.sanitizedHtmlText,
        scrubbedForAi: scrubbedText,
      },
      finalReplySubject: null,
      finalReplyBody: null,
      analystName: null,
      resolvedAt: null,
      createdAt: now,
      updatedAt: now,
    };

    try {
      const { output, modelUsed, tokensUsed } = await runGeminiPhishingTriage({
        tenant,
        subject: parsed.subject,
        scrubbedBody: scrubbedText,
        signals,
      });
      const guarded = applyPostLlmGuardrails(signals, output);
      baseCampaign.aiVerdict = guarded.ai.verdict;
      baseCampaign.riskScore = guarded.finalRiskScore;
      baseCampaign.aiModelUsed = modelUsed;
      baseCampaign.technicalSignals = guarded.signals;
      baseCampaign.aiAnalysis = guarded.ai;
      store.incrementUsage(tenant.id, { campaigns: 1, tokens: tokensUsed });
    } catch (err) {
      baseCampaign.aiError =
        err instanceof Error ? err.message : 'Gemini AI triage failed.';
      store.incrementUsage(tenant.id, { campaigns: 1 });
    }

    store.createCampaign(baseCampaign);
    const report: Report = {
      id: crypto.randomUUID(),
      tenantId: tenant.id,
      campaignId: newCampaignId,
      reporterEmail,
      subject: parsed.subject,
      rawPurged: false,
      replySent: false,
      replySentAt: null,
      reportedAt: now,
    };
    store.addReport(report);
    store.addAuditLog({
      id: crypto.randomUUID(),
      tenantId: tenant.id,
      actor: reporterEmail,
      action: 'REPORT_INGESTED',
      details: {
        campaignId: newCampaignId,
        clusteredIntoExisting: false,
        aiError: baseCampaign.aiError ?? null,
      },
      createdAt: now,
    });

    res.status(201).json({
      report,
      campaign: store.getCampaign(tenant.id, newCampaignId),
      clusteredIntoExisting: false,
      usage,
      quotaWarning,
    });
  });

  app.use('/api/v1', api);

  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      const indexFile = path.join(distDir, 'index.html');
      if (fs.existsSync(indexFile)) {
        res.sendFile(indexFile);
      } else {
        res.status(404).send('Build output not found.');
      }
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`PhishGuard AI server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer();

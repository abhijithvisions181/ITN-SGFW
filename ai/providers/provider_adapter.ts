// ITN SecureGate OS — Provider-Independent AI Adapter Registry
// Supports NVIDIA NIM (primary), OpenAI-Compatible / Self-Hosted vLLM & Ollama, Google Gemini (gemini-4-hydrogen),
// and Deterministic Safe Mode fallback. No API keys or endpoints are accepted from untrusted browser payloads.

import { GoogleGenAI, Type, type Schema } from '@google/genai';
import type { AiProposal, AiProviderPreference } from '../../engine/types.ts';

export interface StructuredProposalDraft {
  intentSummary: string;
  explanation: string;
  riskLevel: AiProposal['riskLevel'];
  actionType: AiProposal['actionType'];
  payload: Record<string, unknown>;
}

export interface ProviderGenericOutput<T> {
  provider: string;
  data: T;
}

export interface AiProviderStatus {
  preferredProvider: AiProviderPreference;
  nvidiaNimConfigured: boolean;
  nvidiaNimModel: string;
  openaiCompatConfigured: boolean;
  openaiCompatModel: string;
  geminiConfigured: boolean;
  geminiModel: string;
  deterministicAvailable: boolean;
}

export interface AiProviderProbeResult {
  activeRoute: string;
  preferredProvider: AiProviderPreference;
  liveExternalModelReachable: boolean;
  latencyMs: number;
  message: string;
}

function extractJsonValue<T>(raw: string): T | null {
  const cleaned = raw.trim().replace(/^```json\s*/i, '').replace(/```$/i, '').trim();
  const startObj = cleaned.indexOf('{');
  const endObj = cleaned.lastIndexOf('}');
  if (startObj === -1 || endObj === -1) return null;
  try {
    return JSON.parse(cleaned.slice(startObj, endObj + 1)) as T;
  } catch {
    return null;
  }
}

export function getAiProviderStatus(preferred: AiProviderPreference = 'AUTO', customModel?: string): AiProviderStatus {
  const nimKey = Boolean(process.env.NVIDIA_NIM_API_KEY?.trim());
  const openaiBase = process.env.OPENAI_COMPAT_BASE_URL?.trim() || '';
  const openaiKey = process.env.OPENAI_COMPAT_API_KEY?.trim() || '';
  const geminiKey = Boolean(process.env.GEMINI_API_KEY?.trim() && process.env.GEMINI_API_KEY !== 'MY_GEMINI_API_KEY');

  return {
    preferredProvider: preferred,
    nvidiaNimConfigured: nimKey,
    nvidiaNimModel: customModel?.trim() || process.env.NVIDIA_NIM_MODEL?.trim() || 'meta/llama-3.3-70b-instruct',
    openaiCompatConfigured: Boolean(openaiBase),
    openaiCompatModel: customModel?.trim() || process.env.OPENAI_COMPAT_MODEL?.trim() || (openaiKey ? 'gpt-4o-mini' : 'llama3.1:70b'),
    geminiConfigured: geminiKey,
    geminiModel: 'gemini-4-hydrogen',
    deterministicAvailable: true,
  };
}

function createGeminiClient(apiKey: string): GoogleGenAI {
  return new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });
}

async function callNvidiaNimJson<T>(
  systemPrompt: string,
  userMessage: string,
  customModel?: string,
): Promise<ProviderGenericOutput<T> | null> {
  const apiKey = process.env.NVIDIA_NIM_API_KEY?.trim();
  if (!apiKey) return null;
  const model = customModel?.trim() || process.env.NVIDIA_NIM_MODEL?.trim() || 'meta/llama-3.3-70b-instruct';

  const res = await fetch('https://integrate.api.nvidia.com/v1/chat/completions', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${apiKey}`,
    },
    body: JSON.stringify({
      model,
      temperature: 0.1,
      max_tokens: 900,
      messages: [
        { role: 'system', content: systemPrompt },
        { role: 'user', content: userMessage },
      ],
    }),
  });

  if (!res.ok) return null;
  const data = (await res.json()) as { choices?: Array<{ message?: { content?: string } }> };
  const text = data.choices?.[0]?.message?.content;
  if (!text) return null;
  const parsed = extractJsonValue<T>(text);
  if (!parsed) return null;
  return { provider: `NVIDIA NIM (${model})`, data: parsed };
}

async function callOpenAiCompatibleJson<T>(
  systemPrompt: string,
  userMessage: string,
  customModel?: string,
): Promise<ProviderGenericOutput<T> | null> {
  const baseUrlRaw = process.env.OPENAI_COMPAT_BASE_URL?.trim();
  if (!baseUrlRaw) return null;
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(baseUrlRaw);
  } catch {
    return null;
  }
  if (parsedUrl.protocol !== 'https:' && parsedUrl.protocol !== 'http:') return null;

  const endpoint = `${parsedUrl.origin}${parsedUrl.pathname.replace(/\/$/, '')}/chat/completions`;
  const apiKey = process.env.OPENAI_COMPAT_API_KEY?.trim();
  const model = customModel?.trim() || process.env.OPENAI_COMPAT_MODEL?.trim() || 'llama3.1:70b';

  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (apiKey) headers.Authorization = `Bearer ${apiKey}`;

  const res = await fetch(endpoint, {
    method: 'POST',
    headers,
    body: JSON.stringify({
      model,
      temperature: 0.1,
      max_tokens: 900,
      messages: [
        { role: 'system', content: systemPrompt },
        { role: 'user', content: userMessage },
      ],
    }),
  });

  if (!res.ok) return null;
  const data = (await res.json()) as { choices?: Array<{ message?: { content?: string } }> };
  const text = data.choices?.[0]?.message?.content;
  if (!text) return null;
  const parsed = extractJsonValue<T>(text);
  if (!parsed) return null;
  return { provider: `OpenAI-Compatible (${model})`, data: parsed };
}

async function callGeminiJson<T>(
  systemPrompt: string,
  userMessage: string,
  responseSchema?: Schema,
): Promise<ProviderGenericOutput<T> | null> {
  const apiKey = process.env.GEMINI_API_KEY?.trim();
  if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') return null;

  const ai = createGeminiClient(apiKey);
  const response = await ai.models.generateContent({
    model: 'gemini-4-hydrogen',
    contents: userMessage,
    config: {
      systemInstruction: systemPrompt,
      responseMimeType: 'application/json',
      ...(responseSchema ? { responseSchema } : {}),
    },
  });
  const text = response.text;
  if (!text) return null;
  const parsed = extractJsonValue<T>(text);
  if (!parsed) return null;
  return { provider: 'Gemini API (gemini-4-hydrogen)', data: parsed };
}

export async function invokePreferredAiStructured<T>(
  preference: AiProviderPreference,
  customModel: string | undefined,
  systemPrompt: string,
  userMessage: string,
  geminiSchema?: Schema,
): Promise<ProviderGenericOutput<T> | null> {
  if (preference === 'DETERMINISTIC') return null;

  const runners: Record<'NVIDIA_NIM' | 'OPENAI_COMPAT' | 'GEMINI', () => Promise<ProviderGenericOutput<T> | null>> = {
    NVIDIA_NIM: () => callNvidiaNimJson<T>(systemPrompt, userMessage, customModel).catch(() => null),
    OPENAI_COMPAT: () => callOpenAiCompatibleJson<T>(systemPrompt, userMessage, customModel).catch(() => null),
    GEMINI: () => callGeminiJson<T>(systemPrompt, userMessage, geminiSchema).catch(() => null),
  };

  const order: Array<'NVIDIA_NIM' | 'OPENAI_COMPAT' | 'GEMINI'> =
    preference === 'AUTO'
      ? ['NVIDIA_NIM', 'OPENAI_COMPAT', 'GEMINI']
      : [
          preference,
          ...(['NVIDIA_NIM', 'OPENAI_COMPAT', 'GEMINI'] as const).filter((p) => p !== preference),
        ];

  for (const key of order) {
    const out = await runners[key]();
    if (out) return out;
  }
  return null;
}

export async function invokePreferredAiProvider(
  preference: AiProviderPreference,
  customModel: string | undefined,
  systemPrompt: string,
  userMessage: string,
): Promise<{ provider: string; draft: StructuredProposalDraft } | null> {
  const proposalSchema: Schema = {
    type: Type.OBJECT,
    properties: {
      intentSummary: { type: Type.STRING },
      explanation: { type: Type.STRING },
      riskLevel: { type: Type.STRING },
      actionType: { type: Type.STRING },
      payload: {
        type: Type.OBJECT,
        properties: {
          ip: { type: Type.STRING },
          name: { type: Type.STRING },
          srcZone: { type: Type.STRING },
          dstZone: { type: Type.STRING },
          srcNetwork: { type: Type.STRING },
          dstNetwork: { type: Type.STRING },
          service: { type: Type.STRING },
          action: { type: Type.STRING },
          domain: { type: Type.STRING },
          parentInterface: { type: Type.STRING },
          vlanId: { type: Type.INTEGER },
          displayName: { type: Type.STRING },
          ipv4Cidr: { type: Type.STRING },
          zoneId: { type: Type.STRING },
          mode: { type: Type.STRING },
          application: { type: Type.STRING },
          bandwidthLimitMbps: { type: Type.NUMBER },
        },
      },
    },
  };

  const out = await invokePreferredAiStructured<StructuredProposalDraft>(
    preference,
    customModel,
    systemPrompt,
    userMessage,
    proposalSchema,
  );
  if (!out) return null;
  return { provider: out.provider, draft: out.data };
}

export async function probeActiveAiProvider(
  preference: AiProviderPreference,
  customModel?: string,
): Promise<AiProviderProbeResult> {
  const start = Date.now();
  const status = getAiProviderStatus(preference, customModel);

  if (preference === 'DETERMINISTIC') {
    return {
      activeRoute: 'SecureGate Deterministic Safe Policy Engine',
      preferredProvider: preference,
      liveExternalModelReachable: false,
      latencyMs: Date.now() - start,
      message: 'Offline deterministic parser selected; zero external LLM calls are performed.',
    };
  }

  const probeSchema: Schema = {
    type: Type.OBJECT,
    properties: {
      status: { type: Type.STRING },
    },
  };

  const out = await invokePreferredAiStructured<{ status: string }>(
    preference,
    customModel,
    'Return ONLY JSON {"status":"ok"}.',
    'Health check ping.',
    probeSchema,
  );

  const latencyMs = Date.now() - start;
  if (out) {
    return {
      activeRoute: out.provider,
      preferredProvider: preference,
      liveExternalModelReachable: true,
      latencyMs,
      message: `Verified live structured JSON response from ${out.provider} in ${latencyMs}ms.`,
    };
  }

  return {
    activeRoute: 'SecureGate Deterministic Safe Policy Engine (Fallback)',
    preferredProvider: preference,
    liveExternalModelReachable: false,
    latencyMs,
    message: status.nvidiaNimConfigured || status.openaiCompatConfigured || status.geminiConfigured
      ? 'External provider did not respond; falling back to local deterministic policy engine.'
      : 'No external LLM API key configured in server secrets; operating safely via deterministic local policy engine.',
  };
}

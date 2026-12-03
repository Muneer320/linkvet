import { envVar, PRODUCT_NAME } from "./brand.js";
import type { Deps } from "./deps.js";
import { fetchLimited, parseJson } from "./http.js";
import { asArray, asBool, asNumber, asRecord, asString } from "./text.js";
import type { EvidenceItem } from "./types.js";

export async function lookupIntel(url: string, deps: Deps): Promise<{ evidence: EvidenceItem[]; notes: string[] }> {
  const disableIntel = envVar("DISABLE_INTEL");
  if (deps.env[disableIntel] === "1") {
    return { evidence: [], notes: [`Threat-intel lookups disabled (${disableIntel}=1).`] };
  }
  const virusTotal = deps.env.VIRUSTOTAL_API_KEY || deps.env.VT_API_KEY;
  const urlscan = deps.env.URLSCAN_API_KEY;
  const webRisk = deps.env.GOOGLE_WEB_RISK_API_KEY || deps.env.WEBRISK_API_KEY;
  if (!virusTotal && !urlscan && !webRisk) {
    return {
      evidence: [],
      notes: ["Threat-intel lookups skipped (set VIRUSTOTAL_API_KEY, URLSCAN_API_KEY, and/or GOOGLE_WEB_RISK_API_KEY)."],
    };
  }
  const evidence: EvidenceItem[] = [];
  const notes: string[] = [];
  if (virusTotal) await virusTotalLookup(url, virusTotal, deps, evidence, notes);
  else notes.push("VirusTotal skipped (no VIRUSTOTAL_API_KEY).");
  if (webRisk) await webRiskLookup(url, webRisk, deps, evidence, notes);
  else notes.push("Google Web Risk skipped (no GOOGLE_WEB_RISK_API_KEY).");
  if (urlscan) await urlscanLookup(url, urlscan, deps, evidence, notes);
  else notes.push("URLScan skipped (no URLSCAN_API_KEY).");
  return { evidence, notes };
}

async function virusTotalLookup(url: string, key: string, deps: Deps, evidence: EvidenceItem[], notes: string[]): Promise<void> {
  const id = Buffer.from(url, "utf8").toString("base64url");
  try {
    const response = await fetchLimited(`https://www.virustotal.com/api/v3/urls/${id}`, deps, { headers: { "x-apikey": key, accept: "application/json" } });
    if (response.status === 404) {
      notes.push("VirusTotal has no report for this URL.");
      return;
    }
    if (response.status !== 200) {
      notes.push(`VirusTotal lookup failed (HTTP ${response.status}).`);
      return;
    }
    const stats = asRecord(asRecord(asRecord(parseJson(response.text))?.data)?.attributes)?.last_analysis_stats;
    const record = asRecord(stats);
    const malicious = asNumber(record?.malicious) ?? 0;
    const suspicious = asNumber(record?.suspicious) ?? 0;
    const link = `https://www.virustotal.com/gui/url/${id}`;
    if (malicious >= 5) {
      evidence.push(intel("intel.virustotal", 60, "VirusTotal engines flagged this URL", `${malicious} engines called it malicious.`, link));
    } else if (malicious >= 1) {
      evidence.push(intel("intel.virustotal", 35, "VirusTotal has malicious detections", `${malicious} engine(s) called it malicious and ${suspicious} called it suspicious.`, link));
    } else if (suspicious >= 1) {
      evidence.push(intel("intel.virustotal", 15, "VirusTotal has suspicious detections", `${suspicious} engine(s) called it suspicious and none called it malicious.`, link));
    } else {
      evidence.push({
        id: "intel.virustotal",
        level: "info",
        title: "VirusTotal",
        detail: "No malicious or suspicious detections in the last analysis stats.",
        url: link,
        source: "intel",
      });
    }
  } catch (err) {
    notes.push(`VirusTotal lookup failed: ${err instanceof Error ? err.message : String(err)}`);
  }
}

async function webRiskLookup(url: string, key: string, deps: Deps, evidence: EvidenceItem[], notes: string[]): Promise<void> {
  const endpoint = new URL("https://webrisk.googleapis.com/v1/uris:search");
  endpoint.searchParams.set("uri", url);
  endpoint.searchParams.append("threatTypes", "MALWARE");
  endpoint.searchParams.append("threatTypes", "SOCIAL_ENGINEERING");
  endpoint.searchParams.append("threatTypes", "UNWANTED_SOFTWARE");
  endpoint.searchParams.set("key", key);
  try {
    const response = await fetchLimited(endpoint.toString(), deps, { headers: { accept: "application/json" } });
    if (response.status !== 200) {
      notes.push(`Google Web Risk lookup failed (HTTP ${response.status}).`);
      return;
    }
    const threat = asRecord(asRecord(parseJson(response.text))?.threat);
    const types = asArray(threat?.threatTypes).map((item) => asString(item)).filter((item): item is string => Boolean(item));
    if (types.length > 0) {
      evidence.push(intel("intel.webrisk", 70, "Google Web Risk lists this URL", `Threat types: ${types.join(", ")}.`, "https://cloud.google.com/web-risk/docs/lookup-api"));
    } else {
      evidence.push({
        id: "intel.webrisk",
        level: "info",
        title: "Google Web Risk",
        detail: "No malware, social engineering, or unwanted software listing.",
        url: "https://cloud.google.com/web-risk/docs/lookup-api",
        source: "intel",
      });
    }
  } catch (err) {
    notes.push(`Google Web Risk lookup failed: ${err instanceof Error ? err.message : String(err)}`);
  }
}

async function urlscanLookup(url: string, key: string, deps: Deps, evidence: EvidenceItem[], notes: string[]): Promise<void> {
  const endpoint = `https://urlscan.io/api/v1/search/?q=${encodeURIComponent(`page.url:"${url}"`)}&size=5`;
  try {
    const response = await fetchLimited(endpoint, deps, { headers: { "api-key": key, accept: "application/json" } });
    if (response.status !== 200) {
      notes.push(`URLScan lookup failed (HTTP ${response.status}). ${PRODUCT_NAME} does not submit new scans.`);
      return;
    }
    const results = asArray(asRecord(parseJson(response.text))?.results);
    const malicious = results.find((item) => {
      const verdicts = asRecord(asRecord(item)?.verdicts);
      return asBool(asRecord(verdicts?.overall)?.malicious) === true || asBool(asRecord(verdicts?.urlscan)?.malicious) === true;
    });
    if (malicious) {
      const record = asRecord(malicious);
      const uuid = asString(asRecord(record?.task)?.uuid);
      evidence.push(intel("intel.urlscan", 40, "URLScan has a malicious verdict", `A public URLScan result marks this URL malicious. ${PRODUCT_NAME} did not submit a new scan.`, uuid ? `https://urlscan.io/result/${uuid}` : "https://urlscan.io"));
    } else if (results.length === 0) {
      notes.push(`URLScan has no public scans for this URL. ${PRODUCT_NAME} does not submit new scans.`);
    } else {
      evidence.push({
        id: "intel.urlscan",
        level: "info",
        title: "URLScan",
        detail: `Found ${results.length} public scan(s) and none were marked malicious. ${PRODUCT_NAME} does not submit new scans.`,
        url: "https://urlscan.io",
        source: "intel",
      });
    }
  } catch (err) {
    notes.push(`URLScan lookup failed: ${err instanceof Error ? err.message : String(err)}`);
  }
}

function intel(id: string, weight: number, title: string, detail: string, url: string): EvidenceItem {
  return { id, level: "risk", title, detail, url, weight, source: "intel" };
}

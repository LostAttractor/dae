import { useEffect, useState } from "react";
import { Button, LinkButton } from "@cloudflare/kumo/components/button";
import { certificateRequest, errorMessage, request } from "./api.ts";
import { CertificateDownload } from "./certificate-panel.tsx";
import { byId } from "./dom.ts";
import { createView } from "./react-view.ts";
import type { CertificateMetadata } from "./types.ts";
import { codeBlock } from "./ui.ts";

const trustResults = {
  untested: "",
  trusted: "CA trusted by this browser",
  mismatch: "The HTTPS endpoint returned a different CA fingerprint. Stop installation and verify the fingerprint on your router before continuing.",
  failed: "Could not verify browser trust. Check your router connection and that this CA is trusted for websites, then test again.",
};

function Setup() {
  const [ca, setCA] = useState<CertificateMetadata>();
  const [busy, setBusy] = useState(true);
  const [loadError, setLoadError] = useState("");
  const [result, setResult] = useState<keyof typeof trustResults>("untested");
  async function loadCA() {
    setBusy(true);
    setLoadError("");
    try { setCA(await request<CertificateMetadata>("/api/certificate")); }
    catch (error) { setLoadError(errorMessage(error)); }
    finally { setBusy(false); }
  }
  useEffect(() => { void loadCA(); }, []);
  async function verify() {
    setBusy(true);
    try { setResult((await certificateRequest()).ca_fingerprint === ca?.fingerprint ? "trusted" : "mismatch"); }
    catch { setResult("failed"); }
    finally { setBusy(false); }
  }
  const secure = new URL(location.href);
  if (secure.protocol === "http:") { const port = secure.port || "80"; secure.protocol = "https:"; secure.port = port; }
  return <main className="mx-auto grid w-full max-w-xl gap-5 px-4 py-8 sm:py-14">
    <header className="grid gap-1">
      <h1 className="text-2xl font-semibold">Certificate setup</h1>
      <p className="text-kumo-subtle">Trust the router’s certificate authority (CA) to open the network panel over HTTPS.</p>
    </header>
    <fieldset id="controls" aria-label="Certificate installation" aria-busy={busy} disabled={busy} className="grid min-w-0 divide-y divide-kumo-hairline rounded-xl bg-kumo-base px-4 ring ring-kumo-line sm:px-6">
      {ca ? <>
        <section className="grid gap-2 py-5">
          <h2 className="font-semibold">1. Verify the fingerprint</h2>
          <p className="text-sm">Compare this SHA-256 fingerprint with the one on your router. Continue only if they match.</p>
          <div className={`grid gap-1 ${codeBlock}`}><strong>{ca.name}</strong><code className="break-all">{ca.fingerprint}</code></div>
        </section>
        <section className="grid justify-items-start gap-2 py-5">
          <h2 className="font-semibold">2. Install the CA on this device</h2>
          <p className="text-sm">Choose the download for your platform. Install it in your device or browser settings and enable trust for websites.</p>
          <CertificateDownload />
          <p id="certificate-test-info" role="status" className="text-sm text-kumo-danger empty:hidden" />
        </section>
        <section className="grid justify-items-start gap-2 py-5">
          <h2 className="font-semibold">3. Test browser trust</h2>
          <Button id="test-certificate" type="button" variant={result === "trusted" ? "secondary" : "primary"} onClick={verify}>{busy ? "Testing…" : "Test certificate"}</Button>
          <p id="certificate-trust-result" role="status" className="text-sm empty:hidden">{busy ? "" : trustResults[result]}</p>
        </section>
      </> : <div className="grid justify-items-start gap-3 py-5" role="status">
        {loadError ? <><p>Could not load the router’s CA. {loadError}</p><Button type="button" onClick={loadCA}>Retry</Button></> : "Loading the router’s CA…"}
      </div>}
    </fieldset>
    {location.protocol === "http:" && <LinkButton href={secure.href} variant={result === "trusted" ? "primary" : "secondary"} className="justify-self-start">Open HTTPS management page</LinkButton>}
    <div id="popup-layer" />
  </main>;
}

document.title = "Network Panel · Certificate setup";
createView(byId("app"))(<Setup />);

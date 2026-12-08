// SPDX-License-Identifier: LGPL-2.1-or-later
//! Direct Microsoft DisplayCatalog REST + Windows Update FE3 SOAP resolver and downloader.
//! Uses strict TLS against SHA-256-pinned Microsoft Root Certificate Authority 2011 for FE3.

use crate::config::{format_utc_iso8601, sha256_file, AppleMusicDep};
use crate::http::{download_streaming, pinned_ca_agent, webpki_agent};
use crate::progress::Reporter;
use base64::Engine;
use roxmltree::Document;
use sha1::{Digest as _, Sha1};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use ureq::Agent;

const FE3_URL: &str = "https://fe3.delivery.mp.microsoft.com/ClientWebService/client.asmx";
const FE3_SECURED_URL: &str =
    "https://fe3.delivery.mp.microsoft.com/ClientWebService/client.asmx/secured";
const SOAP_NS: &str = "http://www.w3.org/2003/05/soap-envelope";
const WU_NS: &str = "http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService";

const DEVICE_ATTRS: &str = concat!(
    "E:BranchReadinessLevel=CBB&amp;DchuNvidiaGrfxExists=1&amp;",
    "ProcessorIdentifier=Intel64%20Family%206%20Model%2063%20Stepping%202&amp;",
    "CurrentBranch=rs4_release&amp;DataVer_RS5=1942&amp;FlightRing=Retail&amp;",
    "AttrDataVer=57&amp;InstallLanguage=en-US&amp;DchuAmdGrfxExists=1&amp;",
    "OSUILocale=en-US&amp;InstallationType=Client&amp;FlightingBranchName=&amp;",
    "Version_RS5=10&amp;UpgEx_RS5=Green&amp;GStatus_RS5=2&amp;OSSkuId=48&amp;",
    "App=WU&amp;InstallDate=1529700913&amp;ProcessorManufacturer=GenuineIntel&amp;",
    "AppVer=10.0.17134.471&amp;OSArchitecture=AMD64&amp;UpdateManagementGroup=2&amp;",
    "IsDeviceRetailDemo=0&amp;IsFlightingEnabled=0&amp;DchuIntelGrfxExists=1&amp;",
    "TelemetryLevel=1&amp;DefaultUserRegion=244&amp;DeferFeatureUpdatePeriodInDays=365&amp;",
    "Bios=Unknown&amp;WuClientVer=10.0.17134.471&amp;PausedFeatureStatus=1&amp;",
    "Free=8to16&amp;OSVersion=10.0.22631.3007&amp;DeviceFamily=Windows.Desktop"
);

const CALLER_ATTRS: &str = concat!(
    "E:Interactive=1&amp;IsSeeker=1&amp;Acquisition=1&amp;SheddingAware=1&amp;",
    "Id=Acquisition%3BMicrosoft.WindowsStore_8wekyb3d8bbwe&amp;"
);

#[derive(Debug, Clone)]
pub struct ResolvedBundle {
    pub version: String,
    pub url: String,
    pub expected_size: Option<u64>,
    pub expected_sha1_b64: Option<String>,
    pub expected_sha256: Option<String>,
}

fn soap_header(action: &str, to_url: &str) -> String {
    let created = format_utc_iso8601(0);
    let expires = format_utc_iso8601(300);
    format!(
        r#"  <s:Header>
    <a:Action s:mustUnderstand="1">http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService/{action}</a:Action>
    <a:MessageID>urn:uuid:00000000-0000-4000-8000-000000000001</a:MessageID>
    <a:To s:mustUnderstand="1">{to_url}</a:To>
    <o:Security s:mustUnderstand="1" xmlns:o="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd">
      <u:Timestamp u:Id="_0">
        <u:Created>{created}</u:Created>
        <u:Expires>{expires}</u:Expires>
      </u:Timestamp>
      <wuws:WindowsUpdateTicketsToken wsu:id="ClientMSA" xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd" xmlns:wuws="http://schemas.microsoft.com/msus/2014/10/WindowsUpdateAuthorization">
        <TicketType Name="MSA" Version="1.0" Policy="MBI_SSL"><user/></TicketType>
        <TicketType Name="AAD" Version="1.0" Policy="MBI_SSL"/>
      </wuws:WindowsUpdateTicketsToken>
    </o:Security>
  </s:Header>"#
    )
}

fn fe3_post(agent: &Agent, url: &str, body: &str) -> Result<String, String> {
    let mut resp = agent
        .post(url)
        .header("Content-Type", "application/soap+xml; charset=utf-8")
        .send(body)
        .map_err(|e| format!("FE3 SOAP POST to {url} failed: {e}"))?;
    resp.body_mut()
        .with_config()
        .limit(16 * 1024 * 1024)
        .read_to_string()
        .map_err(|e| format!("failed to read FE3 SOAP response: {e}"))
}

fn find_descendant_text<'a>(doc: &'a Document<'a>, ns: &str, name: &str) -> Option<&'a str> {
    doc.descendants()
        .find(|n| n.is_element() && n.tag_name().name() == name && n.tag_name().namespace() == Some(ns))
        .and_then(|n| n.text())
}

fn resolve_file_url(
    agent: &Agent,
    update_id: &str,
    revision: u32,
    want_sha1_b64: Option<&str>,
) -> Result<Option<String>, String> {
    let body = format!(
        r#"<s:Envelope xmlns:a="http://www.w3.org/2005/08/addressing" xmlns:s="{SOAP_NS}" xmlns:u="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">
{}
  <s:Body>
    <GetExtendedUpdateInfo2 xmlns="{WU_NS}">
      <updateIDs>
        <UpdateIdentity>
          <UpdateID>{update_id}</UpdateID>
          <RevisionNumber>{revision}</RevisionNumber>
        </UpdateIdentity>
      </updateIDs>
      <infoTypes>
        <XmlUpdateFragmentType>FileUrl</XmlUpdateFragmentType>
      </infoTypes>
      <deviceAttributes>{DEVICE_ATTRS}</deviceAttributes>
    </GetExtendedUpdateInfo2>
  </s:Body>
</s:Envelope>"#,
        soap_header("GetExtendedUpdateInfo2", FE3_SECURED_URL)
    );
    let xml = fe3_post(agent, FE3_SECURED_URL, &body)?;
    let doc = Document::parse(&xml).map_err(|e| format!("invalid FE3 FileUrl XML: {e}"))?;

    let mut fallback_url: Option<String> = None;
    for loc in doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "FileLocation")
    {
        let digest = loc
            .children()
            .find(|c| c.is_element() && c.tag_name().name() == "FileDigest")
            .and_then(|c| c.text())
            .unwrap_or("");
        let url = loc
            .children()
            .find(|c| c.is_element() && c.tag_name().name() == "Url")
            .and_then(|c| c.text())
            .unwrap_or("");
        if !url.starts_with("http://") && !url.starts_with("https://") {
            continue;
        }
        if let Some(want) = want_sha1_b64 {
            if digest == want {
                return Ok(Some(url.to_string()));
            }
        }
        if fallback_url.is_none() && url.contains(".tlu.dl.delivery.mp.microsoft.com/") {
            fallback_url = Some(url.to_string());
        }
    }
    Ok(if want_sha1_b64.is_some() {
        None
    } else {
        fallback_url
    })
}

fn fetch_wu_category_id(product_id: &str) -> Result<String, String> {
    let url = format!(
        "https://displaycatalog.mp.microsoft.com/v7.0/products?bigIds={product_id}&market=US&languages=en-us&MS-CV=DGU1mcuYo0WMMp+F.1"
    );
    let agent = webpki_agent();
    let mut resp = agent
        .get(&url)
        .call()
        .map_err(|e| format!("DisplayCatalog request failed: {e}"))?;
    let json_text = resp
        .body_mut()
        .with_config()
        .limit(8 * 1024 * 1024)
        .read_to_string()
        .map_err(|e| format!("failed to read DisplayCatalog response: {e}"))?;
    let val: serde_json::Value =
        serde_json::from_str(&json_text).map_err(|e| format!("invalid DisplayCatalog JSON: {e}"))?;

    let products = val
        .get("Products")
        .and_then(|p| p.as_array())
        .ok_or_else(|| "DisplayCatalog returned no Products".to_string())?;
    let first = products
        .first()
        .ok_or_else(|| format!("DisplayCatalog returned empty Products for {product_id}"))?;
    for avail in first
        .get("DisplaySkuAvailabilities")
        .and_then(|a| a.as_array())
        .into_iter()
        .flatten()
    {
        let fd = avail
            .pointer("/Sku/Properties/FulfillmentData")
            .and_then(|v| {
                if let Some(s) = v.as_str() {
                    serde_json::from_str::<serde_json::Value>(s).ok()
                } else {
                    Some(v.clone())
                }
            });
        if let Some(id) = fd
            .as_ref()
            .and_then(|v| v.get("WuCategoryId"))
            .and_then(|v| v.as_str())
        {
            if !id.is_empty() {
                return Ok(id.to_string());
            }
        }
    }
    Err("DisplayCatalog response missing WuCategoryId".to_string())
}

fn parse_ver_tuple(ver: &str) -> Vec<u64> {
    ver.split('.').filter_map(|p| p.parse::<u64>().ok()).collect()
}

#[derive(Debug, Clone)]
struct Candidate {
    update_id: String,
    revision: u32,
    moniker: String,
    bundle_size: Option<u64>,
    bundle_sha1_b64: Option<String>,
}

fn select_best_apple_build(updates: HashMap<String, Candidate>) -> Option<(String, Candidate)> {
    let mut apple_builds: Vec<(Vec<u64>, u32, String, String, String, Candidate)> = updates
        .into_values()
        .filter_map(|c| {
            if !c.moniker.starts_with("AppleInc.AppleMusicWin_") {
                return None;
            }
            // Require a parsed .msixbundle File entry with a digest so digest-less non-bundle
            // entries cannot fall back to an arbitrary unverified CDN URL.
            if c.bundle_sha1_b64.as_deref().map(str::is_empty).unwrap_or(true) {
                return None;
            }
            let ver = extract_version_from_moniker(&c.moniker)?;
            let rev = c.revision;
            let uid = c.update_id.clone();
            let mon = c.moniker.clone();
            Some((parse_ver_tuple(&ver), rev, uid, mon, ver, c))
        })
        .collect();
    // Deterministic ordering independent of HashMap iteration order.
    apple_builds.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
            .then_with(|| a.3.cmp(&b.3))
    });
    apple_builds.pop().map(|(_, _, _, _, ver, c)| (ver, c))
}

fn extract_version_from_moniker(moniker: &str) -> Option<String> {
    for part in moniker.split('_') {
        let nums: Vec<&str> = part.split('.').collect();
        if nums.len() == 4 && nums.iter().all(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit())) {
            return Some(part.to_string());
        }
    }
    None
}

/// Resolve the Apple Music `.msixbundle` download URL directly from Microsoft FE3:
/// 1. Try the pinned `(update_id, revision)` from `versions.json` first.
/// 2. Fall back to DisplayCatalog + FE3 `GetCookie` + `SyncUpdates` -> latest Retail build.
pub fn resolve_apple_music_bundle(
    cfg: &AppleMusicDep,
    ms_root_ca_der: &[u8],
    reporter: Reporter,
) -> Result<ResolvedBundle, String> {
    let fe3_agent = pinned_ca_agent(ms_root_ca_der)?;

    reporter.info(&format!(
        "querying Microsoft Update FE3 for pinned Apple Music {} (strict MS Root CA 2011 TLS)",
        cfg.version
    ));
    match resolve_file_url(
        &fe3_agent,
        &cfg.fe3.update_id,
        cfg.fe3.revision,
        Some(&cfg.fe3.bundle_sha1_b64),
    ) {
        Ok(Some(url)) => {
            return Ok(ResolvedBundle {
                version: cfg.version.clone(),
                url,
                expected_size: Some(cfg.fe3.bundle_size),
                expected_sha1_b64: Some(cfg.fe3.bundle_sha1_b64.clone()),
                expected_sha256: cfg.fe3.bundle_sha256.clone(),
            });
        }
        Ok(None) => {
            reporter.warn(
                "pinned FE3 revision no longer returned a download URL; querying current Retail catalog",
            );
        }
        Err(e) => {
            reporter.warn(&format!(
                "pinned FE3 lookup failed ({e}); trying DisplayCatalog + FE3 SyncUpdates fallback"
            ));
        }
    }

    let wu_cat = fetch_wu_category_id(&cfg.store_product_id).unwrap_or_else(|_| cfg.wu_category_id.clone());
    let now_iso = format_utc_iso8601(0);

    let cookie_body = format!(
        r#"<s:Envelope xmlns:a="http://www.w3.org/2005/08/addressing" xmlns:s="{SOAP_NS}" xmlns:u="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">
{}
  <s:Body>
    <GetCookie xmlns="{WU_NS}">
      <lastChange>2020-01-01T00:00:00Z</lastChange>
      <currentTime>{now_iso}</currentTime>
      <protocolVersion>1.81</protocolVersion>
    </GetCookie>
  </s:Body>
</s:Envelope>"#,
        soap_header("GetCookie", FE3_URL)
    );
    let cookie_xml = fe3_post(&fe3_agent, FE3_URL, &cookie_body)?;
    let cookie_doc =
        Document::parse(&cookie_xml).map_err(|e| format!("invalid FE3 GetCookie XML: {e}"))?;
    let exp = find_descendant_text(&cookie_doc, WU_NS, "Expiration")
        .ok_or_else(|| "FE3 GetCookie missing Expiration".to_string())?;
    let enc = find_descendant_text(&cookie_doc, WU_NS, "EncryptedData")
        .ok_or_else(|| "FE3 GetCookie missing EncryptedData".to_string())?;

    let sync_body = format!(
        r#"<s:Envelope xmlns:a="http://www.w3.org/2005/08/addressing" xmlns:s="{SOAP_NS}" xmlns:u="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">
{}
  <s:Body>
    <SyncUpdates xmlns="{WU_NS}">
      <cookie><Expiration>{exp}</Expiration><EncryptedData>{enc}</EncryptedData></cookie>
      <parameters>
        <ExpressQuery>false</ExpressQuery>
        <InstalledNonLeafUpdateIDs>
          <int>1</int><int>2</int><int>3</int><int>11</int><int>19</int><int>2359974</int><int>5169044</int><int>8788830</int><int>23110993</int><int>23110994</int><int>59830006</int><int>59830007</int><int>59830008</int><int>60484010</int><int>62450018</int><int>62450019</int><int>62450020</int><int>98959022</int><int>98959023</int><int>98959024</int><int>98959025</int><int>98959026</int><int>129905029</int><int>130040030</int><int>130040031</int><int>130040032</int><int>130040033</int><int>138372035</int><int>138372036</int><int>139536037</int><int>158941041</int><int>158941042</int><int>158941043</int><int>158941044</int>
        </InstalledNonLeafUpdateIDs>
        <OtherCachedUpdateIDs/>
        <SkipSoftwareSync>false</SkipSoftwareSync>
        <NeedTwoGroupOutOfScopeUpdates>true</NeedTwoGroupOutOfScopeUpdates>
        <FilterAppCategoryIds><CategoryIdentifier><Id>{wu_cat}</Id></CategoryIdentifier></FilterAppCategoryIds>
        <TreatAppCategoryIdsAsInstalled>true</TreatAppCategoryIdsAsInstalled>
        <AlsoPerformRegularSync>false</AlsoPerformRegularSync>
        <ComputerSpec/>
        <ExtendedUpdateInfoParameters>
          <XmlUpdateFragmentTypes><XmlUpdateFragmentType>Extended</XmlUpdateFragmentType></XmlUpdateFragmentTypes>
          <Locales><string>en-US</string><string>en</string></Locales>
        </ExtendedUpdateInfoParameters>
        <ClientPreferredLanguages><string>en-US</string></ClientPreferredLanguages>
        <ProductsParameters>
          <SyncCurrentVersionOnly>false</SyncCurrentVersionOnly>
          <DeviceAttributes>{DEVICE_ATTRS}</DeviceAttributes>
          <CallerAttributes>{CALLER_ATTRS}</CallerAttributes>
          <Products/>
        </ProductsParameters>
      </parameters>
    </SyncUpdates>
  </s:Body>
</s:Envelope>"#,
        soap_header("SyncUpdates", FE3_URL)
    );
    let sync_xml = fe3_post(&fe3_agent, FE3_URL, &sync_body)?;
    let sync_doc =
        Document::parse(&sync_xml).map_err(|e| format!("invalid FE3 SyncUpdates XML: {e}"))?;

    let mut updates: HashMap<String, Candidate> = HashMap::new();
    for ui in sync_doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "UpdateInfo")
    {
        let num_id = ui
            .children()
            .find(|c| c.is_element() && c.tag_name().name() == "ID")
            .and_then(|c| c.text())
            .unwrap_or("")
            .to_string();
        let inner_xml = ui
            .children()
            .find(|c| c.is_element() && c.tag_name().name() == "Xml")
            .and_then(|c| c.text())
            .unwrap_or("");
        let wrapped = format!("<Root>{inner_xml}</Root>");
        let Ok(frag) = Document::parse(&wrapped) else {
            continue;
        };
        let Some(ident) = frag
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "UpdateIdentity")
        else {
            continue;
        };
        let update_id = ident.attribute("UpdateID").unwrap_or("").to_string();
        let revision = ident
            .attribute("RevisionNumber")
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(1);
        let moniker = frag
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "AppxMetadata")
            .and_then(|n| n.attribute("PackageMoniker"))
            .unwrap_or("")
            .to_string();
        if !num_id.is_empty() && !update_id.is_empty() {
            updates.insert(
                num_id,
                Candidate {
                    update_id,
                    revision,
                    moniker,
                    bundle_size: None,
                    bundle_sha1_b64: None,
                },
            );
        }
    }

    for upd in sync_doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "Update")
    {
        let num_id = upd
            .children()
            .find(|c| c.is_element() && c.tag_name().name() == "ID")
            .and_then(|c| c.text())
            .unwrap_or("");
        let Some(entry) = updates.get_mut(num_id) else {
            continue;
        };
        let inner_xml = upd
            .children()
            .find(|c| c.is_element() && c.tag_name().name() == "Xml")
            .and_then(|c| c.text())
            .unwrap_or("");
        let wrapped = format!("<Root>{inner_xml}</Root>");
        let Ok(frag) = Document::parse(&wrapped) else {
            continue;
        };
        for file in frag
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "File")
        {
            let fname = file.attribute("FileName").unwrap_or("");
            if fname.to_ascii_lowercase().ends_with(".msixbundle") {
                entry.bundle_size = file.attribute("Size").and_then(|s| s.parse::<u64>().ok());
                entry.bundle_sha1_b64 = file.attribute("Digest").map(str::to_string);
            }
        }
    }

    let (version, best) = select_best_apple_build(updates)
        .ok_or_else(|| "FE3 SyncUpdates returned no AppleInc.AppleMusicWin .msixbundle builds".to_string())?;

    let url = resolve_file_url(
        &fe3_agent,
        &best.update_id,
        best.revision,
        best.bundle_sha1_b64.as_deref(),
    )?
    .ok_or_else(|| format!("FE3 returned no download URL for Apple Music {version}"))?;

    Ok(ResolvedBundle {
        version,
        url,
        expected_size: best.bundle_size,
        expected_sha1_b64: best.bundle_sha1_b64,
        expected_sha256: None,
    })
}

/// Download (or reuse cached verified) `.msixbundle` from Microsoft's CDN.
pub fn download_bundle(
    resolved: &ResolvedBundle,
    cache_dir: &Path,
    stage_id: &str,
    reporter: Reporter,
) -> Result<PathBuf, String> {
    let dest = cache_dir
        .join("downloads")
        .join(format!("AppleMusicWin_{}.msixbundle", resolved.version));

    if dest.is_file() {
        let size_ok = resolved
            .expected_size
            .map(|sz| fs::metadata(&dest).map(|m| m.len() == sz).unwrap_or(false))
            .unwrap_or(true);
        let hash_ok = if let Some(ref want_256) = resolved.expected_sha256 {
            sha256_file(&dest)
                .map(|got| got.eq_ignore_ascii_case(want_256))
                .unwrap_or(false)
        } else if let Some(ref want_b64) = resolved.expected_sha1_b64 {
            fs::File::open(&dest)
                .ok()
                .and_then(|mut f| {
                    let mut h = Sha1::new();
                    std::io::copy(&mut f, &mut h).ok()?;
                    Some(base64::engine::general_purpose::STANDARD.encode(h.finalize()) == *want_b64)
                })
                .unwrap_or(false)
        } else {
            false
        };
        if size_ok && hash_ok {
            reporter.info(&format!(
                "reusing cached verified Apple Music {} bundle",
                resolved.version
            ));
            return Ok(dest);
        }
    }

    reporter.info(&format!(
        "downloading Apple Music {} from Microsoft CDN",
        resolved.version
    ));
    let dl = download_streaming(&resolved.url, &dest, resolved.expected_size, stage_id, reporter)?;

    if let Some(ref want_256) = resolved.expected_sha256 {
        if !dl.sha256_hex.eq_ignore_ascii_case(want_256) {
            let _ = fs::remove_file(&dest);
            return Err(format!(
                "downloaded bundle SHA-256 mismatch: got {}, expected {want_256}",
                dl.sha256_hex
            ));
        }
    }
    if let Some(ref want_b64) = resolved.expected_sha1_b64 {
        let got_b64 = base64::engine::general_purpose::STANDARD.encode(dl.sha1_bytes);
        if got_b64 != *want_b64 {
            let _ = fs::remove_file(&dest);
            return Err(format!(
                "downloaded bundle SHA-1 mismatch: got {got_b64}, expected {want_b64}"
            ));
        }
    }
    if let Some(want_sz) = resolved.expected_size {
        if dl.bytes != want_sz {
            let _ = fs::remove_file(&dest);
            return Err(format!(
                "downloaded bundle size mismatch: got {} bytes, expected {want_sz}",
                dl.bytes
            ));
        }
    }

    Ok(dest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::sha256_hex;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    fn tmp_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let d = std::env::temp_dir().join(format!(
            "aio-fe3-test-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn spawn_single_http_server(body: Vec<u8>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut req_buf = [0u8; 1024];
                let _ = stream.read(&mut req_buf);
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(hdr.as_bytes());
                let _ = stream.write_all(&body);
            }
        });
        format!("http://{addr}/bundle.msixbundle")
    }

    #[test]
    fn nit1_download_bundle_verifies_pinned_sha256_and_removes_bad_file() {
        let d = tmp_dir("sha256");
        let payload = b"synthetic-bundle-bytes-v1".to_vec();
        let good_sha256 = sha256_hex(&payload);
        let good_sha1 = base64::engine::general_purpose::STANDARD.encode(Sha1::digest(&payload));

        // Mismatched SHA-256 fails and deletes the downloaded file even when SHA-1 matches.
        let url_bad = spawn_single_http_server(payload.clone());
        let bad_resolved = ResolvedBundle {
            version: "1.1792.39942.0".to_string(),
            url: url_bad,
            expected_size: Some(payload.len() as u64),
            expected_sha1_b64: Some(good_sha1.clone()),
            expected_sha256: Some("0".repeat(64)),
        };
        let err = download_bundle(&bad_resolved, &d, "download_msix", Reporter::new(false))
            .unwrap_err();
        assert!(err.contains("SHA-256 mismatch"), "unexpected err: {err}");
        assert!(!d.join("downloads/AppleMusicWin_1.1792.39942.0.msixbundle").exists());

        // Matching SHA-256 succeeds and reuses cache without touching network on second call.
        let url_good = spawn_single_http_server(payload.clone());
        let good_resolved = ResolvedBundle {
            version: "1.1792.39942.0".to_string(),
            url: url_good,
            expected_size: Some(payload.len() as u64),
            expected_sha1_b64: Some(good_sha1),
            expected_sha256: Some(good_sha256),
        };
        let p1 = download_bundle(&good_resolved, &d, "download_msix", Reporter::new(false))
            .expect("good bundle sha256 must pass");
        assert!(p1.is_file());

        // Second call uses a dead URL to prove verified SHA-256 cache reuse succeeded.
        let cached_resolved = ResolvedBundle {
            url: "http://127.0.0.1:1/unreachable".to_string(),
            ..good_resolved
        };
        let p2 = download_bundle(&cached_resolved, &d, "download_msix", Reporter::new(false))
            .expect("cached sha256 bundle must be reused");
        assert_eq!(p1, p2);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn cut1_select_best_apple_build_skips_digestless_and_is_deterministic() {
        for round in 0..20u32 {
            let mut map = HashMap::new();
            // Higher version but NO bundle digest -> must be ignored.
            map.insert(
                format!("nodigest-{round}"),
                Candidate {
                    update_id: "ffff".into(),
                    revision: 9,
                    moniker: "AppleInc.AppleMusicWin_1.9999.0.0_neutral_~_nzyj5cx40ttqa".into(),
                    bundle_size: None,
                    bundle_sha1_b64: None,
                },
            );
            // Two equal-version entries with different revisions / update_ids.
            map.insert(
                format!("a-{round}"),
                Candidate {
                    update_id: "aaaa".into(),
                    revision: 1,
                    moniker: "AppleInc.AppleMusicWin_1.1792.40000.0_neutral_~_nzyj5cx40ttqa".into(),
                    bundle_size: Some(100),
                    bundle_sha1_b64: Some("digestA=".into()),
                },
            );
            map.insert(
                format!("b-{round}"),
                Candidate {
                    update_id: "bbbb".into(),
                    revision: 2,
                    moniker: "AppleInc.AppleMusicWin_1.1792.40000.0_neutral_~_nzyj5cx40ttqa".into(),
                    bundle_size: Some(200),
                    bundle_sha1_b64: Some("digestB=".into()),
                },
            );
            let (ver, best) = select_best_apple_build(map).expect("must find best bundle");
            assert_eq!(ver, "1.1792.40000.0");
            assert_eq!(best.update_id, "bbbb");
            assert_eq!(best.revision, 2);
            assert_eq!(best.bundle_sha1_b64.as_deref(), Some("digestB="));
        }
    }
}

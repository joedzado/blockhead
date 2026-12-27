(() => {
  const say = (m) => { const e = document.getElementById("passkey-status"); if (e) e.textContent = m; };
  const post = async (url, body) => {
    const csrf = document.querySelector("[data-csrf]")?.dataset.csrf || "";
    const res = await fetch(url, {
      method: "POST",
      headers: { "content-type": "application/json", "x-csrf-token": csrf },
      body: JSON.stringify(body),
    });
    const j = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(j.error || "Failed.");
    return j;
  };
  const getAssertion = async () => {
    const s = await post("/passkey/login/options", {});
    const c = (await navigator.credentials.get({
      publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(s.options),
    })).toJSON();
    return {
      challenge_id: s.challenge_id, credential_id: c.rawId,
      client_data_json: c.response.clientDataJSON, authenticator_data: c.response.authenticatorData,
      signature: c.response.signature, user_handle: c.response.userHandle || "",
    };
  };
  const register = async (label) => {
    const s = await post("/passkey/register/options", { display_name: label });
    const { response: r } = (await navigator.credentials.create({
      publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(s.options),
    })).toJSON();
    await post("/passkey/register/finish", {
      challenge_id: s.challenge_id, client_data_json: r.clientDataJSON,
      attestation_object: r.attestationObject, label,
    });
  };
  document.addEventListener("click", async (ev) => {
    const btn = ev.target.closest("[data-passkey]");
    if (!btn) return;
    ev.preventDefault();
    if (!window.PublicKeyCredential?.parseCreationOptionsFromJSON) return say("Passkeys need HTTPS or localhost.");
    const kind = btn.dataset.passkey;
    say("Waiting for passkey…");
    try {
      if (kind === "signin") { await post("/passkey/login/finish", await getAssertion()); location.assign("/"); }
      else if (kind === "signup") { await register(btn.dataset.label || "Owner"); location.assign("/"); }
      else if (kind === "add") { await register("Device"); say("Passkey added."); location.reload(); }
      else if (kind === "authorize") {
        if (btn.dataset.enrollFirst === "1") await register("Primary");
        await post("/peers/authorize", { ...await getAssertion(), box_pk: btn.dataset.peerPk || "" });
        location.assign("/peers");
      }
    } catch (e) { say(e.name === "NotAllowedError" ? "Cancelled." : (e.message || "Passkey failed.")); }
  });
})();

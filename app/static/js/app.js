"use strict";

const message = document.getElementById("auth-message");
const requestForm = document.getElementById("request-code-form");
const verifyForm = document.getElementById("verify-code-form");
const logoutButton = document.getElementById("logout-button");
let pendingEmail = "";

async function postJson(path, body) {
  const response = await fetch(path, {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body)
  });
  let data = {};
  try { data = await response.json(); } catch (_) { /* generic response below */ }
  if (!response.ok) throw new Error(data.detail || "Something went wrong. Please try again.");
  return data;
}

if (requestForm) {
  requestForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = requestForm.querySelector("button");
    pendingEmail = document.getElementById("email").value.trim();
    button.disabled = true;
    message.textContent = "Requesting a code…";
    try {
      const result = await postJson("/api/auth/request-code", { email: pendingEmail });
      message.textContent = result.message;
      verifyForm.hidden = false;
      document.getElementById("code").focus();
    } catch (error) {
      message.textContent = error.message;
    } finally {
      button.disabled = false;
    }
  });
}

if (verifyForm) {
  verifyForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = verifyForm.querySelector("button");
    const code = document.getElementById("code").value.trim();
    button.disabled = true;
    message.textContent = "Verifying…";
    try {
      await postJson("/api/auth/verify", { email: pendingEmail, code });
      window.location.assign("/");
    } catch (error) {
      message.textContent = error.message;
    } finally {
      button.disabled = false;
    }
  });
}

if (logoutButton) {
  logoutButton.addEventListener("click", async () => {
    logoutButton.disabled = true;
    try {
      await postJson("/api/auth/logout", {});
      window.location.assign("/");
    } catch (error) {
      message.textContent = error.message;
      logoutButton.disabled = false;
    }
  });
}

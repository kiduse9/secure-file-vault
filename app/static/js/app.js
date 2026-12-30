"use strict";

const message = document.getElementById("auth-message");
const loginForm = document.getElementById("login-form");
const registerForm = document.getElementById("register-form");
const registrationVerifyForm = document.getElementById("registration-verify-form");
const recoveryRequestForm = document.getElementById("recovery-request-form");
const recoveryVerifyForm = document.getElementById("recovery-verify-form");
const newPasswordForm = document.getElementById("new-password-form");
const logoutButton = document.getElementById("logout-button");
let registrationEmail = "";
let recoveryEmail = "";

async function postJson(path, body) {
  const response = await fetch(path, {
    method: "POST", credentials: "same-origin",
    headers: { "Content-Type": "application/json" }, body: JSON.stringify(body)
  });
  let data = {};
  try { data = await response.json(); } catch (_) {}
  if (!response.ok) throw new Error(data.detail || "Something went wrong. Please try again.");
  return data;
}

function setBusy(form, busy, label) {
  const button = form.querySelector("button[type=submit]");
  if (!button) return;
  button.disabled = busy;
  if (label) button.textContent = label;
}

const showLogin = document.getElementById("show-login");
const showRegister = document.getElementById("show-register");
if (showLogin && showRegister) {
  showLogin.addEventListener("click", () => {
    loginForm.hidden = false; registerForm.hidden = true; registrationVerifyForm.hidden = true;
    message.textContent = "";
  });
  showRegister.addEventListener("click", () => {
    loginForm.hidden = true; registerForm.hidden = false; registrationVerifyForm.hidden = true;
    message.textContent = "";
  });
}

if (loginForm) loginForm.addEventListener("submit", async (event) => {
  event.preventDefault(); setBusy(loginForm, true);
  message.textContent = "Signing in…";
  try {
    await postJson("/api/auth/login", {
      email: document.getElementById("login-email").value.trim(),
      password: document.getElementById("login-password").value
    });
    window.location.assign("/");
  } catch (error) { message.textContent = error.message; setBusy(loginForm, false); }
});

if (registerForm) registerForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const password = document.getElementById("register-password").value;
  const confirm = document.getElementById("register-confirm").value;
  if (password !== confirm) { message.textContent = "The passwords do not match."; return; }
  registrationEmail = document.getElementById("register-email").value.trim();
  setBusy(registerForm, true); message.textContent = "Creating your account…";
  try {
    const result = await postJson("/api/auth/register", { email: registrationEmail, password });
    message.textContent = result.message;
    registrationVerifyForm.hidden = false;
    document.getElementById("registration-code").focus();
  } catch (error) { message.textContent = error.message; }
  finally { setBusy(registerForm, false); }
});

if (registrationVerifyForm) registrationVerifyForm.addEventListener("submit", async (event) => {
  event.preventDefault(); setBusy(registrationVerifyForm, true); message.textContent = "Verifying email…";
  try {
    await postJson("/api/auth/verify-registration", {
      email: registrationEmail, code: document.getElementById("registration-code").value.trim()
    });
    window.location.assign("/");
  } catch (error) { message.textContent = error.message; setBusy(registrationVerifyForm, false); }
});

if (recoveryRequestForm) recoveryRequestForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  recoveryEmail = document.getElementById("recovery-email").value.trim();
  setBusy(recoveryRequestForm, true); message.textContent = "Requesting recovery email…";
  try {
    const result = await postJson("/api/auth/forgot-password", { email: recoveryEmail });
    message.textContent = result.message;
    recoveryRequestForm.hidden = true;
    recoveryVerifyForm.hidden = false;
    document.getElementById("recovery-code").focus();
  } catch (error) { message.textContent = error.message; }
  finally { setBusy(recoveryRequestForm, false); }
});

if (recoveryVerifyForm) recoveryVerifyForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  setBusy(recoveryVerifyForm, true); message.textContent = "Checking recovery code…";
  try {
    await postJson("/api/auth/verify-recovery", {
      email: recoveryEmail, code: document.getElementById("recovery-code").value.trim()
    });
    recoveryVerifyForm.hidden = true; newPasswordForm.hidden = false;
    document.getElementById("new-password").focus();
    message.textContent = "Email verified. Choose a new password.";
  } catch (error) { message.textContent = error.message; setBusy(recoveryVerifyForm, false); }
});

if (newPasswordForm) newPasswordForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const password = document.getElementById("new-password").value;
  if (password !== document.getElementById("confirm-password").value) {
    message.textContent = "The passwords do not match."; return;
  }
  setBusy(newPasswordForm, true); message.textContent = "Updating password…";
  try {
    const result = await postJson("/api/auth/reset-password", { password });
    message.textContent = result.message;
    newPasswordForm.hidden = true;
  } catch (error) { message.textContent = error.message; }
  finally { setBusy(newPasswordForm, false); }
});

if (logoutButton) logoutButton.addEventListener("click", async () => {
  logoutButton.disabled = true;
  try { await postJson("/api/auth/logout", {}); window.location.assign("/"); }
  catch (error) { message.textContent = error.message; logoutButton.disabled = false; }
});

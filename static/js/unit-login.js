"use strict";

const unitLoginForm = document.querySelector("[data-unit-login-form]");

if (unitLoginForm instanceof HTMLFormElement) {
    const submitButton = unitLoginForm.querySelector('button[type="submit"]');
    const statusMessage = document.getElementById("unit-login-status");

    unitLoginForm.addEventListener("submit", () => {
        unitLoginForm.setAttribute("aria-busy", "true");
        if (submitButton instanceof HTMLButtonElement) {
            submitButton.disabled = true;
            submitButton.textContent = "Signing in...";
        }
        if (statusMessage) {
            statusMessage.textContent = "Signing in. Please wait.";
        }
    });
}

const passwordField = document.querySelector("#password");
const toggle = document.querySelector(".password-toggle");

if (passwordField && toggle) {
  toggle.hidden = false;
  toggle.addEventListener("click", () => {
    const reveal = passwordField.type === "password";
    passwordField.type = reveal ? "text" : "password";
    toggle.textContent = reveal ? "Hide" : "Show";
    toggle.setAttribute("aria-label", reveal ? "Hide password" : "Show password");
  });
  toggle.setAttribute("aria-label", "Show password");
}

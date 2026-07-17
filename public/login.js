const form = document.querySelector("#login-form");
const errorBox = document.querySelector("#login-error");

fetch("/api/me").then((response) => {
  if (response.ok) window.location.replace("/app");
});

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  errorBox.textContent = "";
  const button = form.querySelector("button");
  button.disabled = true;
  button.firstChild.textContent = "Signing in ";
  try {
    const response = await fetch("/api/auth/login", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        email: document.querySelector("#email").value,
        password: document.querySelector("#password").value
      })
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Unable to sign in");
    window.location.replace("/app");
  } catch (error) {
    errorBox.textContent = error.message;
    button.disabled = false;
    button.firstChild.textContent = "Open console ";
  }
});

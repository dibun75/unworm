// Adds a "Copy" button to the install commands.
for (const pre of document.querySelectorAll(".install pre")) {
  const button = document.createElement("button");
  const text = pre.querySelector("code").textContent;
  button.type = "button";
  button.className = "copy";
  button.textContent = "Copy";
  button.setAttribute("aria-live", "polite");
  button.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(text);
      button.textContent = "Copied";
    } catch {
      button.textContent = "Select and copy";
    }
    setTimeout(() => (button.textContent = "Copy"), 2000);
  });
  pre.append(button);
}

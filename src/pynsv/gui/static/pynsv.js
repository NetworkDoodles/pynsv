// The pages work without this. It saves a click here and there.
"use strict";

// A list to choose from does so at once, without the button next to it.
for (const form of document.querySelectorAll("form[data-auto]")) {
  form.querySelector("button").hidden = true;
  form.addEventListener("change", () => form.requestSubmit());
}

// Copy a text to paste it elsewhere.
for (const button of document.querySelectorAll("button[data-copy]")) {
  if (!navigator.clipboard) break;
  const label = button.lastChild;
  const usual = label.textContent;
  button.hidden = false;
  button.addEventListener("click", async () => {
    await navigator.clipboard.writeText(document.getElementById(button.dataset.copy).textContent);
    label.textContent = "Copied";
    setTimeout(() => { label.textContent = usual; }, 1500);
  });
}

// What goes to another system takes a moment, and must not go there twice.
for (const form of document.querySelectorAll("form[data-once]")) {
  form.addEventListener("submit", () => {
    const button = form.querySelector("button");
    button.disabled = true;
    button.textContent = form.dataset.once;
  });
}

// How far a snapshot is.
const LOOKS = {
  waiting: ["cyan", "Waiting"], reading: ["cyan", "Reading"], read: ["green", "Read"],
  partly: ["amber", "In part"], failed: ["red", "No answer"],
};
const panel = document.querySelector("[data-job]");
if (panel) {
  const rows = new Map([...panel.querySelectorAll("[data-device]")]
    .map((row) => [row.dataset.device, row]));
  const look = async () => {
    let job;
    try {
      job = await (await fetch("/job")).json();
    } catch {
      setTimeout(look, 2000);
      return;
    }
    panel.querySelector("[data-count]").textContent = job.finished;
    panel.querySelector("progress").value = job.finished;
    for (const [name, [state, said]] of Object.entries(job.rows)) {
      const row = rows.get(name);
      const pill = row.querySelector(".pill");
      pill.className = `pill ${LOOKS[state][0]}${state === "reading" ? " busy" : ""}`;
      pill.textContent = LOOKS[state][1];
      row.querySelector(".sub").textContent = said;
    }
    if (!job.over) {
      setTimeout(look, 400);
    } else if (job.rows && Object.values(job.rows).every(([state]) => state === "read")) {
      setTimeout(() => { location.href = panel.dataset.job; }, 500);
    } else {
      location.reload();      // something to read here first
    }
  };
  look();
}

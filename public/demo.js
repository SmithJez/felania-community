const devices = [
  { id: 1, name: "studio-gateway-01", site: "Frankfurt studio", kind: "Linux", status: "online", version: "v1.4.2", cpu: 22.4, memory: 43.8, disk: 31.2, latency: 18, rssi: -48 },
  { id: 2, name: "yard-openwrt-03", site: "Amsterdam yard", kind: "OpenWrt", status: "online", version: "v23.05", cpu: 31.7, memory: 52.1, disk: 18.9, latency: 34, rssi: -57 },
  { id: 3, name: "sensor-bridge-08", site: "Toronto lab", kind: "ESP32", status: "online", version: "v2.8.1", cpu: 15.2, memory: 48.3, disk: 9.4, latency: 41, rssi: -66 },
  { id: 4, name: "packing-kiosk-02", site: "Frankfurt warehouse", kind: "Linux", status: "online", version: "v1.4.2", cpu: 38.1, memory: 61.4, disk: 44.8, latency: 16, rssi: -52 },
  { id: 5, name: "coldroom-gateway-01", site: "Amsterdam warehouse", kind: "Gateway", status: "online", version: "v1.3.9", cpu: 27.8, memory: 39.7, disk: 28.5, latency: 22, rssi: -61 }
];

let selectedId = 1;
let filter = "all";
let releaseSequence = 0;
let releaseState = { status: "ready", phase: 0, targets: ["pending","pending","pending","pending","pending"] };
let preflightState = "idle";

function escapeHtml(value) {
  return String(value).replace(/[&<>'"]/g, (char) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", "'": "&#39;", '"': "&quot;" })[char]);
}

function badge(status) {
  return `<span class="status-badge ${status}"><i></i>${status}</span>`;
}

function visibleDevices() {
  if (filter === "online") return devices.filter((device) => device.status === "online");
  if (filter === "attention") return devices.filter((device) => device.status !== "online");
  return devices;
}

function renderRelease() {
  const label = releaseState.status.replaceAll("_", " ");
  const badgeClass = releaseState.status === "succeeded" ? "succeeded" : releaseState.status === "rolled_back" ? "rolled_back" : releaseState.status === "failed" ? "failed" : releaseState.status === "ready" ? "pending" : "in_progress";
  document.querySelector("#demo-release-status").className = `status-badge ${badgeClass}`;
  document.querySelector("#demo-release-status").innerHTML = `<i></i>${label}`;
  [["#demo-phase-canary",1],["#demo-phase-health",2],["#demo-phase-fleet",3]].forEach(([selector,phase])=>{const node=document.querySelector(selector);node.classList.toggle("active",releaseState.phase===phase);node.classList.toggle("complete",releaseState.phase>phase||releaseState.status==="succeeded");});
  document.querySelector("#demo-release-targets").innerHTML = devices.map((device,index)=>`<div><span class="target-state ${releaseState.targets[index]}"></span><strong>${escapeHtml(device.name)}</strong><small>${index===0?"CANARY":"FLEET"}</small>${badge(releaseState.targets[index])}</div>`).join("");
}

function renderPreflight() {
  const target=document.querySelector("#demo-preflight"),result=document.querySelector("#demo-preflight-result"),button=document.querySelector("#demo-preflight-button");
  target.classList.toggle("checking",preflightState==="checking");target.classList.toggle("passed",preflightState==="passed");button.disabled=preflightState==="checking";
  if(preflightState==="idle")result.innerHTML=`<p>Resolve the mutable tag, inspect its platforms and compare it with the target fleet before canary deployment.</p>`;
  else if(preflightState==="checking")result.innerHTML=`<p>Reading Registry V2 manifest and comparing five device platforms…</p>`;
  else result.innerHTML=`<div class="demo-preflight-proof"><span><small>IMMUTABLE DIGEST</small><code>sha256:a24e8b42c94f…</code></span><span><small>IMAGE PLATFORMS</small><b>linux/amd64</b><b>linux/arm64</b></span><span><small>TARGETS</small><strong>5 / 5 PASS</strong></span></div>`;
}

function runPreflight() { const sequence=++releaseSequence;preflightState="checking";renderPreflight();setTimeout(()=>{if(sequence!==releaseSequence)return;preflightState="passed";renderPreflight();},700); }

function runRelease(shouldFail) {
  const sequence=++releaseSequence;
  preflightState="checking";renderPreflight();releaseState={status:"ready",phase:0,targets:["pending","pending","pending","pending","pending"]};renderRelease();
  setTimeout(()=>{if(sequence!==releaseSequence)return;preflightState="passed";renderPreflight();releaseState={status:"in_progress",phase:1,targets:["running","pending","pending","pending","pending"]};renderRelease();},700);
  setTimeout(()=>{if(sequence!==releaseSequence)return;releaseState.phase=2;releaseState.targets[0]="succeeded";renderRelease();},1400);
  setTimeout(()=>{if(sequence!==releaseSequence)return;releaseState.phase=3;releaseState.targets=["succeeded","running","running","running","running"];renderRelease();},2200);
  setTimeout(()=>{if(sequence!==releaseSequence)return;if(shouldFail){releaseState.status="rolling_back";releaseState.targets=["rollback_running","failed","skipped","skipped","skipped"];renderRelease();}else{releaseState.status="succeeded";releaseState.phase=4;releaseState.targets=["succeeded","succeeded","succeeded","succeeded","succeeded"];renderRelease();}},3200);
  if(shouldFail)setTimeout(()=>{if(sequence!==releaseSequence)return;releaseState.status="rolled_back";releaseState.phase=4;releaseState.targets=["rolled_back","failed","skipped","skipped","skipped"];renderRelease();},4300);
}

function render() {
  const online = devices.filter((device) => device.status === "online").length;
  const attention = devices.length - online;
  document.querySelector("#demo-online").textContent = online;
  document.querySelector("#demo-attention").textContent = attention;
  document.querySelector("#demo-latency").innerHTML = `${Math.round(devices.reduce((sum, device) => sum + device.latency, 0) / devices.length)}<em>ms</em>`;
  document.querySelector("#count-all").textContent = devices.length;
  document.querySelector("#count-online").textContent = online;
  document.querySelector("#count-attention").textContent = attention;
  document.querySelector("#incident-banner").classList.toggle("hidden", attention === 0);
  renderRelease();
  renderPreflight();

  document.querySelector("#demo-device-list").innerHTML = visibleDevices().map((device) => `
    <button class="demo-device ${device.id === selectedId ? "active" : ""}" data-device="${device.id}">
      <span class="device-kind">${escapeHtml(device.kind.slice(0, 2).toUpperCase())}</span>
      <span><strong>${escapeHtml(device.name)}</strong><small>${escapeHtml(device.site)} · ${escapeHtml(device.kind)}</small></span>
      <code>${device.latency}ms</code>${badge(device.status)}
    </button>`).join("") || `<div class="empty-state">No devices in this filter.</div>`;
  renderDetail();
}

function renderDetail() {
  const device = devices.find((item) => item.id === selectedId) || devices[0];
  document.querySelector("#detail-name").textContent = device.name;
  document.querySelector("#detail-status").innerHTML = badge(device.status);
  document.querySelector("#detail-site").textContent = `${device.site} · ${device.kind}`;
  document.querySelector("#detail-version").textContent = device.version;
  document.querySelector("#chart-value").textContent = `${device.cpu.toFixed(1)}%`;
  document.querySelector("#detail-memory").textContent = `${device.memory.toFixed(1)}%`;
  document.querySelector("#detail-disk").textContent = `${device.disk.toFixed(1)}%`;
  document.querySelector("#detail-latency").textContent = `${device.latency}ms`;
  document.querySelector("#detail-rssi").textContent = `${device.rssi} dBm`;
  const values = Array.from({ length: 10 }, (_, index) => Math.max(5, Math.min(96, device.cpu + Math.sin(index * 1.7 + device.id) * 12)));
  document.querySelector("#chart-bars").innerHTML = values.map((value) => `<i style="height:${value}%"></i>`).join("");
}

document.querySelector("#demo-device-list").addEventListener("click", (event) => {
  const button = event.target.closest("[data-device]");
  if (!button) return;
  selectedId = Number(button.dataset.device);
  render();
});

document.querySelectorAll("[data-filter]").forEach((button) => button.addEventListener("click", () => {
  filter = button.dataset.filter;
  document.querySelectorAll("[data-filter]").forEach((item) => item.classList.toggle("active", item === button));
  render();
}));

document.querySelector("#incident-button").addEventListener("click", () => {
  runRelease(true);
});

document.querySelector("#recover-button").addEventListener("click", () => {
  runRelease(false);
});
document.querySelector("#demo-preflight-button").addEventListener("click",runPreflight);

document.querySelector("#inspect-incident").addEventListener("click", () => {
  filter = "attention";
  document.querySelectorAll("[data-filter]").forEach((item) => item.classList.toggle("active", item.dataset.filter === "attention"));
  document.querySelector(".demo-dashboard").scrollIntoView({ behavior: "smooth" });
  render();
});

setInterval(() => {
  devices.filter((device) => device.status !== "offline").forEach((device) => {
    device.cpu = Math.max(5, Math.min(96, device.cpu + (Math.random() - 0.5) * 5));
    device.latency = Math.max(8, Math.round(device.latency + (Math.random() - 0.5) * 6));
  });
  document.querySelector("#heartbeat-time").textContent = "just now";
  render();
}, 4000);

render();

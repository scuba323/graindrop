import { NETWORK_HRP, validateScrupleAddress } from '/bech32m.mjs';

const els = {
  networkBadge: document.getElementById('network-badge'),
  nodeBadge: document.getElementById('node-badge'),
  statBalance: document.getElementById('stat-balance'),
  statDrip: document.getElementById('stat-drip'),
  statHeight: document.getElementById('stat-height'),
  statCooldown: document.getElementById('stat-cooldown'),
  form: document.getElementById('drip-form'),
  input: document.getElementById('address-input'),
  kindPill: document.getElementById('address-kind'),
  walletBtn: document.getElementById('wallet-btn'),
  hint: document.getElementById('address-hint'),
  claimBtn: document.getElementById('claim-btn'),
  banner: document.getElementById('status-banner'),
  refreshBtn: document.getElementById('refresh-btn'),
  dripsEmpty: document.getElementById('drips-empty'),
  dripsTable: document.getElementById('drips-table'),
  dripsBody: document.getElementById('drips-body'),
};

let currentNetwork = 'testnet';
let explorerUrl = '';
let isSubmitting = false;

function formatCooldown(secs) {
  if (secs < 60) return `${secs}s`;
  if (secs < 3600) return `${Math.round(secs / 60)}m`;
  return `${(secs / 3600).toFixed(1).replace(/\.0$/, '')}h`;
}

function shortHex(str, head = 10, tail = 8) {
  if (!str || str.length <= head + tail + 3) return str || '';
  return `${str.slice(0, head)}...${str.slice(-tail)}`;
}

function timeAgo(ts) {
  const s = Math.max(0, Math.floor((Date.now() - ts) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}

function showBanner(type, message, txid = null) {
  els.banner.className = `banner ${type}`;
  els.banner.textContent = '';
  const msg = document.createElement('div');
  msg.textContent = message;
  els.banner.appendChild(msg);

  if (txid) {
    const meta = document.createElement('div');
    meta.className = 'tx-meta';
    const label = document.createElement('span');
    label.textContent = `txid: ${shortHex(txid, 14, 12)}`;
    meta.appendChild(label);

    const copyBtn = document.createElement('button');
    copyBtn.type = 'button';
    copyBtn.className = 'ghost-btn';
    copyBtn.textContent = 'Copy TxID';
    copyBtn.addEventListener('click', async () => {
      await navigator.clipboard.writeText(txid);
      copyBtn.textContent = 'Copied!';
      setTimeout(() => { copyBtn.textContent = 'Copy TxID'; }, 1500);
    });
    meta.appendChild(copyBtn);

    if (explorerUrl) {
      const link = document.createElement('a');
      link.href = `${explorerUrl.replace(/\/$/, '')}/${txid}`;
      link.target = '_blank';
      link.rel = 'noopener noreferrer';
      link.textContent = 'View in Explorer ↗';
      meta.appendChild(link);
    }
    els.banner.appendChild(meta);
  }
}

function validateInput() {
  const val = els.input.value.trim();
  if (!val) {
    els.input.className = '';
    els.kindPill.classList.add('hidden');
    const hrp = NETWORK_HRP[currentNetwork] || 'txsl';
    els.hint.textContent = `Enter a valid ${hrp}1p... (single-sig) or ${hrp}1z... (multisig) address.`;
    els.hint.className = 'hint';
    els.claimBtn.disabled = true;
    return false;
  }

  const res = validateScrupleAddress(val, currentNetwork);
  if (res.valid) {
    els.input.className = 'is-valid';
    els.kindPill.textContent = res.kind;
    els.kindPill.classList.remove('hidden');
    els.hint.textContent = `Valid ${currentNetwork} address`;
    els.hint.className = 'hint ok';
    els.claimBtn.disabled = isSubmitting;
    return true;
  }

  els.input.className = 'is-invalid';
  els.kindPill.classList.add('hidden');
  els.hint.textContent = res.error;
  els.hint.className = 'hint error';
  els.claimBtn.disabled = true;
  return false;
}

function hasLeadingZeroBits(bytes, bits) {
  const fullBytes = Math.floor(bits / 8);
  const remBits = bits % 8;
  for (let i = 0; i < fullBytes; i++) {
    if (bytes[i] !== 0) return false;
  }
  if (remBits > 0) {
    const mask = 0xff << (8 - remBits);
    if ((bytes[fullBytes] & mask) !== 0) return false;
  }
  return true;
}

async function solvePow(challenge, difficulty) {
  if (!difficulty) return 0;
  const encoder = new TextEncoder();
  let nonce = 0;
  while (true) {
    const data = encoder.encode(`${challenge}:${nonce}`);
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', data));
    if (hasLeadingZeroBits(digest, difficulty)) {
      return nonce;
    }
    nonce++;
  }
}

function renderDrips(drips) {
  els.dripsBody.textContent = '';
  if (!drips || drips.length === 0) {
    els.dripsEmpty.classList.remove('hidden');
    els.dripsTable.classList.add('hidden');
    return;
  }
  els.dripsEmpty.classList.add('hidden');
  els.dripsTable.classList.remove('hidden');

  for (const d of drips) {
    const tr = document.createElement('tr');

    const tdAddr = document.createElement('td');
    tdAddr.className = 'mono';
    tdAddr.title = d.address;
    tdAddr.textContent = shortHex(d.address, 12, 8);

    const tdKind = document.createElement('td');
    tdKind.textContent = d.kind || 'single-sig';

    const tdAmt = document.createElement('td');
    tdAmt.className = 'mono';
    tdAmt.textContent = `℈${d.amountXsl}`;

    const tdTx = document.createElement('td');
    tdTx.className = 'mono';
    if (explorerUrl) {
      const a = document.createElement('a');
      a.href = `${explorerUrl.replace(/\/$/, '')}/${d.txid}`;
      a.target = '_blank';
      a.rel = 'noopener noreferrer';
      a.textContent = shortHex(d.txid, 10, 6);
      tdTx.appendChild(a);
    } else {
      tdTx.title = d.txid;
      tdTx.textContent = shortHex(d.txid, 10, 6);
    }

    const tdTime = document.createElement('td');
    tdTime.textContent = timeAgo(d.timestamp);

    tr.append(tdAddr, tdKind, tdAmt, tdTx, tdTime);
    els.dripsBody.appendChild(tr);
  }
}

async function refreshStatus() {
  try {
    const res = await fetch('/api/status');
    const data = await res.json();
    currentNetwork = data.network || 'testnet';
    explorerUrl = data.explorerUrl || '';

    els.networkBadge.textContent = data.dryRun ? `${currentNetwork} (dry-run)` : currentNetwork;
    els.networkBadge.className = `badge ${data.dryRun ? 'badge-dry' : 'badge-network'}`;

    if (data.node?.online) {
      els.nodeBadge.textContent = 'node online';
      els.nodeBadge.className = 'badge badge-online';
    } else {
      els.nodeBadge.textContent = 'node offline';
      els.nodeBadge.className = 'badge badge-offline';
    }

    const hrp = NETWORK_HRP[currentNetwork] || 'txsl';
    els.input.placeholder = `${hrp}1p... or ${hrp}1z...`;

    els.statBalance.textContent = data.balance?.available
      ? `℈${Number(data.balance.spendableXsl).toFixed(2)}`
      : 'Unavailable';
    els.statDrip.textContent = `℈${data.dripAmountXsl}`;
    els.statHeight.textContent = data.node?.tipHeight != null ? `#${data.node.tipHeight}` : '—';
    els.statCooldown.textContent = formatCooldown(data.cooldownSeconds || 3600);

    renderDrips(data.recentDrips);
    validateInput();
  } catch {
    els.nodeBadge.textContent = 'unreachable';
    els.nodeBadge.className = 'badge badge-offline';
  }
}

els.input.addEventListener('input', validateInput);
els.refreshBtn.addEventListener('click', refreshStatus);

function initWalletProvider() {
  if (!window.scruple) return;
  els.walletBtn.classList.remove('hidden');

  if (!els.walletBtn.dataset.bound) {
    els.walletBtn.dataset.bound = '1';
    els.walletBtn.addEventListener('click', async () => {
      try {
        const res = await window.scruple.connect();
        if (res.network && res.network !== currentNetwork) {
          showBanner(
            'error',
            `window.scruple is on "${res.network}", but this faucet is on "${currentNetwork}". Switch network in the extension popup.`,
          );
          return;
        }
        els.input.value = res.address;
        validateInput();
        els.banner.classList.add('hidden');
      } catch (err) {
        showBanner('error', err.message || 'Failed to read address from window.scruple');
      }
    });

    window.scruple.on('accountsChanged', (addrs) => {
      if (Array.isArray(addrs) && addrs[0]) {
        els.input.value = addrs[0];
        validateInput();
      }
    });
  }
}

initWalletProvider();
window.addEventListener('scruple#initialized', initWalletProvider);

els.form.addEventListener('submit', async (e) => {
  e.preventDefault();
  if (isSubmitting || !validateInput()) return;

  isSubmitting = true;
  els.claimBtn.disabled = true;
  const address = els.input.value.trim();

  try {
    showBanner('info', 'Requesting anti-spam PoW challenge...');
    const chRes = await fetch('/api/challenge');
    const ch = await chRes.json();

    if (ch.difficulty > 0) {
      showBanner('info', `Solving ${ch.difficulty}-bit SHA-256 PoW challenge...`);
    }
    const nonce = await solvePow(ch.challenge, ch.difficulty);

    showBanner('info', 'Broadcasting SQIsign transaction (--fast-fluff)...');
    const dripRes = await fetch('/api/drip', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        address,
        challenge: ch.challenge,
        difficulty: ch.difficulty,
        expiresAt: ch.expiresAt,
        sig: ch.sig,
        nonce,
      }),
    });

    const result = await dripRes.json();
    if (!dripRes.ok || !result.ok) {
      showBanner('error', result.error || 'Drip failed');
    } else {
      showBanner(
        'success',
        `Sent ℈${result.amountXsl} XSL to ${result.address}${result.dryRun ? ' (dry-run)' : ''}!`,
        result.txid,
      );
      await refreshStatus();
    }
  } catch (err) {
    showBanner('error', err.message || 'Network error');
  } finally {
    isSubmitting = false;
    validateInput();
  }
});

refreshStatus();
setInterval(refreshStatus, 30_000);

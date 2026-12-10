import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

export class ScrupleCli {
  constructor(config) {
    this.bin = config.scrupleBin;
    this.network = config.network;
    this.rpc = config.scrupleRpc;
    this.dataDir = config.scrupleDataDir;
    this.wallet = config.scrupleWallet;
    this.passphrase = config.scruplePassphrase;
    this.dryRun = config.dryRun;
    this._sendLock = Promise.resolve();
    this._dryBalance = 1000;
  }

  _baseArgs(includeWallet = false) {
    const args = ['--network', this.network, '--data-dir', this.dataDir];
    if (this.rpc) args.push('--rpc', this.rpc);
    if (includeWallet) args.push('--wallet', this.wallet);
    return args;
  }

  _env() {
    if (!this.passphrase) return process.env;
    return { ...process.env, SCRUPLE_PASSPHRASE: this.passphrase };
  }

  async _run(subcommand, subArgs, includeWallet = false, timeoutMs = 30000) {
    const args = [subcommand, ...this._baseArgs(includeWallet), ...subArgs];
    const { stdout, stderr } = await execFileAsync(this.bin, args, {
      env: this._env(),
      timeout: timeoutMs,
      maxBuffer: 1024 * 1024,
    });
    return { stdout: stdout.trim(), stderr: stderr.trim() };
  }

  async getInfo() {
    if (this.dryRun) {
      return { online: true, tipHeight: 420, mempoolCount: 1, peerCount: 4, dryRun: true };
    }
    try {
      const { stdout } = await this._run('info', [], false, 8000);
      const jsonMatch = stdout.match(/\{[\s\S]*\}/);
      if (jsonMatch) {
        const parsed = JSON.parse(jsonMatch[0]);
        return {
          online: true,
          tipHeight: parsed.tip_height ?? parsed.height ?? null,
          mempoolCount: parsed.mempool_count ?? parsed.mempool_txs ?? null,
          peerCount: parsed.peer_count ?? parsed.peers ?? null,
        };
      }
      const num = (re) => {
        const m = stdout.match(re);
        return m ? Number(m[1]) : null;
      };
      return {
        online: true,
        tipHeight: num(/^\s*(?:tip_)?height:\s*(\d+)/im),
        mempoolCount: num(/^\s*mempool:\s*(\d+)/im),
        peerCount: num(/^\s*peers:\s*(\d+)/im),
      };
    } catch (err) {
      return {
        online: false,
        error: (console.error('[faucet] info failed', err), 'Node unreachable'),
        tipHeight: null,
        mempoolCount: null,
        peerCount: null,
      };
    }
  }

  async getBalance() {
    if (this.dryRun) {
      return {
        available: true,
        spendableXsl: this._dryBalance.toFixed(8),
        immatureXsl: '0.00000000',
        pendingXsl: '0.00000000',
        utxoCount: 10,
      };
    }
    try {
      const { stdout } = await this._run('balance', [], true, 12000);
      const spendMatch = stdout.match(/spendable:\s*℈([0-9.]+)\s+XSL\s*\((\d+)\s+grains,\s*(\d+)\s+UTXOs?\)/i);
      const immMatch = stdout.match(/immature:\s*℈([0-9.]+)\s+XSL/i);
      const pendMatch = stdout.match(/pending:\s*℈([0-9.]+)\s+XSL/i);
      return {
        available: true,
        spendableXsl: spendMatch ? spendMatch[1] : '0.00000000',
        utxoCount: spendMatch ? Number(spendMatch[3]) : 0,
        immatureXsl: immMatch ? immMatch[1] : '0.00000000',
        pendingXsl: pendMatch ? pendMatch[1] : '0.00000000',
      };
    } catch (err) {
      return {
        available: false,
        error: (console.error('[faucet] balance failed', err), 'Wallet unavailable'),
        spendableXsl: null,
        immatureXsl: null,
        pendingXsl: null,
        utxoCount: null,
      };
    }
  }

  /**
   * Serializes all outgoing `scruple send` calls so concurrent faucet claims
   * never contend on the same UTXOs or wallet file lock.
   */
  sendDrip(address, amountXsl) {
    const task = this._sendLock.then(() => this._sendDripUnlocked(address, amountXsl));
    this._sendLock = task.catch(() => {});
    return task;
  }

  async _sendDripUnlocked(address, amountXsl) {
    if (this.dryRun) {
      const amt = Number(amountXsl);
      if (this._dryBalance < amt) {
        throw new Error('Dry-run faucet balance exhausted');
      }
      this._dryBalance = Math.max(0, this._dryBalance - amt);
      return {
        txid: crypto.randomBytes(32).toString('hex'),
        dryRun: true,
      };
    }

    const { stdout } = await this._run(
      'send',
      ['--to', address, '--amount', String(amountXsl), '--fast-fluff'],
      true,
      30000,
    );

    const jsonMatch = stdout.match(/\{[\s\S]*\}/);
    if (jsonMatch) {
      const parsed = JSON.parse(jsonMatch[0]);
      if (parsed.txid) {
        return { txid: parsed.txid, dryRun: false };
      }
    }

    const txidMatch = stdout.match(/([0-9a-f]{64})/i);
    if (txidMatch) {
      return { txid: txidMatch[1].toLowerCase(), dryRun: false };
    }

    throw new Error('Transaction broadcast succeeded, but txid could not be parsed from CLI output');
  }
}

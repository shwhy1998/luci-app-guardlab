import { popen, open, unlink, chmod } from 'fs';

const CTL = getenv('GUARDLAB_CTL_BIN') || '/usr/bin/guardlab-ctl';

function shellQuote(s) {
	return "'" + replace(s, "'", "'\\''") + "'";
}

function toInt(v) {
	if (type(v) == 'int')
		return v;
	if (type(v) == 'double')
		return (v != v || v % 1 != 0) ? null : int(v);
	if (type(v) == 'string') {
		let s = trim(v);
		if (match(s, /^-?[0-9]+$/) == null)
			return null;
		let n = int(s);
		return (n == null || n != n) ? null : n;
	}
	return null;
}

function sendJSON(code, statusText, obj) {
	http.status(code, statusText);
	http.prepare_content('application/json; charset=UTF-8');
	http.write(sprintf('%J', obj));
}

function runProofCtl(payload) {
	let mp = popen('mktemp /tmp/guardlab-proof.XXXXXX 2>/dev/null', 'r');
	if (!mp)
		return null;
	let tmpPath = trim(mp.read('all') || '');
	mp.close();
	if (!tmpPath)
		return null;

	chmod(tmpPath, 0o600);
	let f = open(tmpPath, 'w');
	if (!f) {
		unlink(tmpPath);
		return null;
	}

	let written = false;
	try {
		f.write(sprintf('%J', payload));
		written = true;
	} catch (e) {
		written = false;
	}
	f.close();

	if (!written) {
		unlink(tmpPath);
		return null;
	}

	let p = popen(`${shellQuote(CTL)} entry-proof < ${shellQuote(tmpPath)} 2>/dev/null`, 'r');
	if (!p) {
		unlink(tmpPath);
		return null;
	}
	let out = p.read('all') || '';
	p.close();
	unlink(tmpPath);

	if (trim(out) == '')
		return null;
	try {
		let parsed = json(out);
		if (type(parsed) != 'object')
			return null;
		return parsed;
	} catch (e) {
		return null;
	}
}

return {
	entry_proof: function() {
		http.header('Cache-Control', 'no-store');

		if ((http.getenv('REQUEST_METHOD') || '') != 'POST') {
			sendJSON(405, 'Method Not Allowed', { ok: false, error: 'METHOD_NOT_ALLOWED' });
			return;
		}

		if (dispatched?.readonly) {
			sendJSON(403, 'Forbidden', { ok: false, error: 'FORBIDDEN' });
			return;
		}

		let qs = http.getenv('QUERY_STRING') || '';
		if (match(qs, /(^|&)token(=|&|$)/i) != null) {
			sendJSON(403, 'Forbidden', { ok: false, error: 'CSRF_INVALID' });
			return;
		}

		let expectedToken = ctx?.authtoken || '';
		let gotToken = http.formvalue('token') || '';
		if (type(expectedToken) != 'string' || expectedToken == '' ||
		    type(gotToken) != 'string' || gotToken == '' ||
		    gotToken != expectedToken) {
			sendJSON(403, 'Forbidden', { ok: false, error: 'CSRF_INVALID' });
			return;
		}

		if (match(qs, /(^|&)tx_id(=|&|$)/i) != null) {
			sendJSON(400, 'Bad Request', { ok: false, error: 'INVALID_ARGUMENT', field: 'tx_id', message: '参数必须通过请求体提交' });
			return;
		}

		let txId = trim('' + (http.formvalue('tx_id') || ''));
		if (match(txId, /^[0-9a-f]{32}$/) == null) {
			sendJSON(400, 'Bad Request', { ok: false, error: 'INVALID_ARGUMENT', field: 'tx_id', message: '无效的事务标识' });
			return;
		}

		let serverPort = toInt(http.getenv('SERVER_PORT') || 0);
		if (serverPort == null || serverPort < 0 || serverPort > 65535)
			serverPort = 0;

		let payload = {
			tx_id: txId,
			session_id: '' + (ctx?.authsession || ''),
			guardlab_entry_tx: '' + (http.getenv('GUARDLAB_ENTRY_TX') || ''),
			scheme: '' + (http.getenv('REQUEST_SCHEME') || ''),
			https: '' + (http.getenv('HTTPS') || ''),
			server_port: serverPort,
			server_addr: '' + (http.getenv('SERVER_ADDR') || ''),
			remote_addr: '' + (http.getenv('REMOTE_ADDR') || '')
		};

		let res = runProofCtl(payload);
		if (!res) {
			sendJSON(400, 'Bad Request', { ok: false, error: 'COMMAND_FAILED', message: '操作执行失败' });
			return;
		}

		if (res.ok) {
			sendJSON(200, 'OK', {
				ok: true,
				tx_id: (type(res.tx_id) == 'string' && res.tx_id != '') ? res.tx_id : txId,
				proof: (type(res.proof) == 'string') ? res.proof : ''
			});
			return;
		}

		let errCode = (type(res.error) == 'string' && res.error != '')
			? res.error
			: ((type(res.code) == 'string' && res.code != '') ? res.code : 'PROOF_FAILED');
		let isForbidden = (
			errCode == 'UNTRUSTED_PROOF_CONTEXT' ||
			errCode == 'MISSING_SESSION' ||
			errCode == 'LISTENER_MISMATCH' ||
			errCode == 'SERVER_ADDR_MISMATCH' ||
			errCode == 'LAN_ONLY_VIOLATION' ||
			errCode == 'FORBIDDEN'
		);
		let out = {
			ok: false,
			error: errCode,
			message: (type(res.message) == 'string' && res.message != '') ? res.message : '入口校验失败'
		};
		if (type(res.field) == 'string' && res.field != '')
			out.field = res.field;

		sendJSON(isForbidden ? 403 : 400, isForbidden ? 'Forbidden' : 'Bad Request', out);
	}
};

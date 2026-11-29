(function (T) {
	'use strict';
	var esc = T.esc;

	function date(iso) {
		return new Date(iso).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
	}

	T.initAll('.tlders-ssl', 'ssl', function (r) {
		var ok = r.trusted && r.hostname_match && !r.expired && !r.not_yet_valid;
		var expiryTone = r.days_left < 0 ? 'bad' : r.days_left < 14 ? 'warn' : 'ok';
		var html = '<p class="tlders-summary">' + esc(r.host) + ' ' +
			(ok ? T.badge('Valid certificate', 'ok') : T.badge('Problem found', 'bad')) + ' ' +
			T.badge(r.days_left < 0 ? 'Expired' : r.days_left + ' days left', expiryTone) + '</p>';

		html += T.table([
			['Trusted', r.trusted ? 'Yes' : 'No — ' + (r.trust_error || 'untrusted chain')],
			['Hostname match', r.hostname_match ? 'Yes' : 'No'],
			['Common name', r.subject],
			['Issuer', r.issuer],
			['Valid from', date(r.valid_from)],
			['Valid until', date(r.valid_to)],
			['Covered names', r.sans],
			['Chain', r.chain],
			['Key', r.key],
			['Signature', r.signature],
			['Protocol', [r.protocol, r.cipher].filter(Boolean).join(' · ')],
			['Server IP', r.ip]
		]);
		return html;
	});
})(window.TLDers);

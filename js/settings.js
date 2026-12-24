// SPDX-FileCopyrightText: 2026 Nebulas Software
// SPDX-License-Identifier: AGPL-3.0-or-later
/* global OC, t */

(() => {
	'use strict'

	const app = 'ransomware_protection'

	async function post(url, payload) {
		const response = await fetch(url, {
			method: 'POST',
			credentials: 'same-origin',
			headers: {
				'Content-Type': 'application/json',
				'Accept': 'application/json',
				'X-Requested-With': 'XMLHttpRequest',
				'requesttoken': OC.requestToken || document.head.dataset.requesttoken,
			},
			body: JSON.stringify(payload),
		})
		if ([401, 403, 412].includes(response.status) || response.redirected) {
			throw new Error(t(app, 'Confirm your administrator session and reload the page.'))
		}
		const result = await response.json()
		if (!response.ok) {
			throw new Error(result.message || t(app, 'Could not apply these settings.'))
		}
		return result
	}

	function mount() {
		const form = document.getElementById('rp-form')
		if (!form) return

		const fields = form.elements
		const save = form.querySelector('#rp-save')
		const status = form.querySelector('#rp-save-status')
		const discard = form.querySelector('#rp-discard')
		const test = form.querySelector('#rp-test')
		const result = form.querySelector('#rp-result')
		const list = field => field.value.split(/\r?\n/).map(line => line.trim()).filter(Boolean)
		const lists = [...form.querySelectorAll('textarea')]
		const operations = [...form.querySelectorAll('[data-operation]')].map(item => item.dataset.operation)
		let pending = false
		let previewId = 0

		function policy() {
			return {
				mode: fields.mode.value,
				threshold: fields.autoPause.checked ? fields.threshold.valueAsNumber : 0,
				nameAllowance: fields.nameAllowance.valueAsNumber,
				windowMinutes: fields.windowMinutes.valueAsNumber,
				holdMinutes: fields.holdMinutes.valueAsNumber,
				includeCommon: fields.includeCommon.checked,
				notify: fields.notify.checked,
				notifyAdmins: fields.notifyAdmins.checked,
				activity: Object.fromEntries(operations.map(operation => [operation, {
					threshold: fields[operation + 'Threshold'].valueAsNumber,
					windowMinutes: fields[operation + 'Window'].valueAsNumber,
				}])),
				...Object.fromEntries(lists.map(field => [field.name, list(field)])),
			}
		}

		let saved = JSON.stringify(policy())

		function disableNumber(field, disabled) {
			// A disabled input skips browser validation but is still part of the saved policy.
			if (disabled && !field.validity.valid) field.value = field.defaultValue
			field.disabled = disabled
		}

		function refresh() {
			const monitor = fields.mode.value === 'monitor'
			fields.autoPause.disabled = monitor
			const pauseForNames = fields.autoPause.checked && !monitor
			disableNumber(fields.threshold, !pauseForNames)
			disableNumber(fields.nameAllowance, monitor)
			disableNumber(fields.windowMinutes, monitor || (!pauseForNames && fields.nameAllowance.valueAsNumber === 0))
			const activity = operations.some(operation => fields[operation + 'Threshold'].valueAsNumber > 0)
			for (const operation of operations) {
				disableNumber(fields[operation + 'Window'], fields[operation + 'Threshold'].valueAsNumber === 0)
			}
			disableNumber(fields.holdMinutes, monitor || (!pauseForNames && !activity))
			fields.notify.disabled = monitor
			fields.notifyAdmins.disabled = !pauseForNames && !activity
			const dirty = JSON.stringify(policy()) !== saved
			save.disabled = !dirty || pending
			discard.hidden = !dirty
			for (const group of form.querySelectorAll('details')) {
				const count = [...group.querySelectorAll('textarea')].reduce((sum, field) => sum + list(field).length, 0)
				group.querySelector('.rp-quantity').textContent = count
			}
		}

		function clearResult() {
			++previewId
			test.disabled = false
			result.hidden = true
			status.textContent = ''
			refresh()
		}

		function message(element, text, state) {
			element.textContent = text
			element.dataset.state = state
			element.hidden = false
		}

		async function preview() {
			if (!form.reportValidity()) return
			if (!fields.filename.value.trim()) {
				message(result, t(app, 'Enter a file name to test.'), 'error')
				fields.filename.focus()
				return
			}
			const current = ++previewId
			const draft = policy()
			test.disabled = true
			message(result, t(app, 'Checking…'), 'wait')
			try {
				const { match, allowedName } = await post(form.dataset.previewUrl, { policy: draft, filename: fields.filename.value })
				if (current !== previewId) return
				if (allowedName) {
					message(result, t(app, 'Allowed by exact file name. Activity limits and pauses still apply.'), 'clear')
				} else if (!match) {
					message(result, t(app, 'No rule matched this name.'), 'clear')
				} else if (draft.mode === 'monitor') {
					message(result, t(app, 'The “{rule}” rule would log this match and allow the file.', { rule: match.rule }), 'match')
				} else if (match.ambiguous && draft.nameAllowance > 0 && draft.threshold !== 1) {
					message(result, t(app, 'The “{rule}” rule uses the per-user allowance for ambiguous names. The next match depends on recent activity.', { rule: match.rule }), 'match')
				} else {
					message(result, t(app, 'The “{rule}” rule would block this file.', { rule: match.rule }), 'match')
				}
			} catch (error) {
				if (current === previewId) message(result, error.message, 'error')
			} finally {
				if (current === previewId) test.disabled = false
			}
		}

		form.addEventListener('submit', async event => {
			event.preventDefault()
			if (pending || save.disabled) return
			pending = true
			form.inert = true
			message(status, t(app, 'Saving…'), 'wait')
			try {
				if (OC.PasswordConfirmation?.requiresPasswordConfirmation()) {
					await new Promise((resolve, reject) => OC.PasswordConfirmation.requirePasswordConfirmation(
						resolve, {}, () => reject(new Error(t(app, 'Password confirmation cancelled.')))))
				}
				const data = await post(form.dataset.saveUrl, { revision: form.dataset.revision, policy: policy() })
				form.dataset.revision = data.revision
				saved = JSON.stringify(policy())
				for (const input of form.querySelectorAll('input, textarea')) {
					if (input.type === 'checkbox' || input.type === 'radio') input.defaultChecked = input.checked
					else if (input !== fields.filename) input.defaultValue = input.value
				}
				form.querySelector('#rp-counts').textContent = t(app, '{suffixes} suffix and pattern rules · {notes} note rules',
					{ suffixes: data.counts.extension, notes: data.counts.note })
				form.querySelector('.rp-warning')?.remove()
				message(status, t(app, 'Changes saved'), 'clear')
			} catch (error) {
				message(status, error.message, 'error')
			} finally {
				pending = false
				form.inert = false
				refresh()
			}
		})

		// The browser restores the original form values after dispatching reset.
		form.addEventListener('reset', () => requestAnimationFrame(clearResult))
		form.addEventListener('input', clearResult)
		fields.filename.addEventListener('keydown', event => {
			if (event.key === 'Enter') {
				event.preventDefault()
				preview()
			}
		})
		test.addEventListener('click', preview)
		for (const example of form.querySelectorAll('[data-sample]')) {
			example.addEventListener('click', () => {
				fields.filename.value = example.dataset.sample
				preview()
			})
		}
		refresh()
	}

	if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', mount, { once: true })
	else mount()
})()

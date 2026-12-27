// The full login page and the session expiry dialog share the same form.
function mountLogin(container, username, onSuccess) {
    const form = document.createElement('form');
    form.className = 'auth-form';
    form.method = 'post';
    form.action = '/login';
    form.innerHTML = `
        <h1 id="auth-title">${username ? '請重新登入' : '管理員登入'}</h1>
        <p>${username ? '登入已過期。重新登入後，請再次提交尚未儲存的變更。' : '使用管理員帳號進入 WSTunnel 控制台。'}</p>
        <label for="auth-user">管理員帳號</label>
        <input id="auth-user" name="username" autocomplete="username" autocapitalize="none" spellcheck="false" required>
        <label for="auth-pass">密碼</label>
        <div class="field">
            <input id="auth-pass" type="password" name="password" autocomplete="current-password" required>
            <button class="reveal" type="button" aria-label="顯示密碼">
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true">
                    <path d="M2 12Q12 -4 22 12Q12 28 2 12Z"/><circle cx="12" cy="12" r="3"/>
                    <path class="slash" d="M3 3L21 21" visibility="hidden"/>
                </svg>
            </button>
        </div>
        <div role="alert"></div>
        <button class="submit" type="submit">${username ? '繼續使用' : '登入'}</button>
        ${username ? '<a href="/logout">登出並切換帳號</a>' : ''}`;
    const user = form.elements.username;
    const pass = form.elements.password;
    const submit = form.querySelector('.submit');
    const error = form.querySelector('[role=alert]');
    const reveal = form.querySelector('.reveal');
    if (username) {
        user.value = username;
        user.readOnly = true;
        pass.autofocus = true;
    }
    reveal.onclick = () => {
        const show = pass.type === 'password';
        pass.type = show ? 'text' : 'password';
        reveal.setAttribute('aria-label', show ? '隱藏密碼' : '顯示密碼');
        reveal.querySelector('.slash').setAttribute('visibility', show ? 'visible' : 'hidden');
    };
    form.oninput = () => { error.textContent = ''; };
    form.onsubmit = async event => {
        event.preventDefault();
        if (submit.disabled) return;
        const account = username || user.value.trim();
        if (!account) {
            error.textContent = '請輸入管理員帳號。';
            user.focus();
            return;
        }
        const label = submit.textContent;
        submit.disabled = true;
        submit.textContent = '正在驗證…';
        error.textContent = '';
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 15000);
        try {
            const response = await fetch('/login', {
                method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ username: account, password: pass.value }),
                signal: controller.signal
            });
            if (response.status === 401) {
                error.textContent = '帳號或密碼錯誤，請重新輸入。';
                pass.focus();
                pass.select();
                return;
            }
            if (!response.ok) {
                error.textContent = '登入服務暫時無法使用，請稍後再試。';
                return;
            }
            const check = await fetch('/api/whoami', { cache: 'no-store', signal: controller.signal });
            if (check.status === 401) {
                error.textContent = '無法保持登入狀態，請允許此網站使用 Cookie 後再試。';
                return;
            }
            if (!check.ok || (await check.json()).username !== account) {
                error.textContent = '無法確認登入帳號，請重新整理後再試。';
                return;
            }
            pass.value = '';
            onSuccess();
        } catch (err) {
            error.textContent = controller.signal.aborted ? '登入逾時，請再試一次。' : '無法連線，請檢查網路後再試。';
        } finally {
            clearTimeout(timer);
            submit.disabled = false;
            submit.textContent = label;
        }
    };
    container.replaceChildren(form);
}

const $ = selector => document.querySelector(selector);
let currentUser = null;
let avatarData = "";

async function api(path, options = {}) {
  const response = await fetch(path, {
    credentials: "same-origin",
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || "Не удалось выполнить запрос.");
  return data;
}

function initialAvatar(user) {
  const initials = `${user.firstName?.[0] || ""}${user.lastName?.[0] || ""}`.toUpperCase();
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="120" height="120"><rect width="120" height="120" fill="#eee6e8"/><text x="60" y="72" text-anchor="middle" font-family="Arial" font-size="38" fill="#665b5f">${initials}</text></svg>`;
  return `data:image/svg+xml,${encodeURIComponent(svg)}`;
}

function showUser(user) {
  currentUser = user;
  const avatar = user.avatar || initialAvatar(user);
  $("#accountTopName").textContent = `${user.firstName} ${user.lastName}`;
  $("#accountTopAvatar").src = avatar;
  $("#accountProfileForm").elements.firstName.value = user.firstName;
  $("#accountProfileForm").elements.lastName.value = user.lastName;
  $("#accountProfileForm").elements.email.value = user.email;
  $("#accountAvatarPreview").src = avatar;
  $("#accountAvatarPreview").hidden = false;
  $("#accountAvatarPlaceholder").hidden = true;
}

$("#accountAvatarInput").addEventListener("change", event => {
  const file = event.target.files?.[0];
  if (!file) return;
  const message = $("#accountProfileMessage");
  if (!["image/png", "image/jpeg", "image/webp"].includes(file.type)) {
    message.textContent = "Используйте PNG, JPG или WebP.";
    event.target.value = "";
    return;
  }
  if (file.size > 4 * 1024 * 1024) {
    message.textContent = "Фото должно быть меньше 4 МБ.";
    event.target.value = "";
    return;
  }
  const reader = new FileReader();
  reader.onload = () => {
    avatarData = reader.result;
    $("#accountAvatarPreview").src = avatarData;
    $("#accountAvatarPreview").hidden = false;
    $("#accountAvatarPlaceholder").hidden = true;
    message.textContent = "";
  };
  reader.readAsDataURL(file);
});

$("#accountProfileForm").addEventListener("submit", async event => {
  event.preventDefault();
  const form = new FormData(event.currentTarget);
  const message = $("#accountProfileMessage");
  message.textContent = "";
  try {
    const result = await api("/api/me", {
      method: "PATCH",
      body: JSON.stringify({
        firstName: form.get("firstName"),
        lastName: form.get("lastName"),
        avatar: avatarData
      })
    });
    avatarData = "";
    showUser(result.user);
    message.textContent = "Изменения сохранены.";
  } catch (error) {
    message.textContent = error.message;
  }
});

$("#accountPasswordForm").addEventListener("submit", async event => {
  event.preventDefault();
  const form = event.currentTarget;
  const data = Object.fromEntries(new FormData(form).entries());
  const message = $("#accountPasswordMessage");
  message.textContent = "";
  if (data.newPassword !== data.confirmPassword) {
    message.textContent = "Новые пароли не совпадают.";
    return;
  }
  if (data.newPassword.length < 8) {
    message.textContent = "Новый пароль должен содержать минимум 8 символов.";
    return;
  }
  try {
    await api("/api/me/password", {
      method: "PUT",
      body: JSON.stringify({ currentPassword: data.currentPassword, newPassword: data.newPassword })
    });
    form.reset();
    message.textContent = "Пароль успешно обновлён.";
  } catch (error) {
    message.textContent = error.message;
  }
});

$("#accountLogout").addEventListener("click", async () => {
  try {
    await api("/api/auth/logout", { method: "POST", body: "{}" });
  } finally {
    window.location.href = "/";
  }
});

async function boot() {
  try {
    const result = await api("/api/me");
    showUser(result.user);
  } catch {
    window.location.href = "/?login=1";
  }
}

boot();


$("#accountDeleteForm").addEventListener("submit", async event => {
  event.preventDefault();
  const form = event.currentTarget;
  const password = new FormData(form).get("password");
  const message = $("#accountDeleteMessage");
  message.textContent = "";
  if (!window.confirm("Удалить аккаунт и всю историю проверок? Это действие нельзя отменить.")) return;
  try {
    await api("/api/me", {
      method: "DELETE",
      body: JSON.stringify({ password })
    });
    window.location.href = "/?accountDeleted=1";
  } catch (error) {
    message.textContent = error.message;
  }
});

"""The console's pages, part seven: profile pictures. pictures.py checks a picture, cdn.py keeps
it on the Bunny CDN; this module decides who may see and change whose picture:

* every administrator sets and removes their own (My account);
* a role that may change users sets and removes a user's (the user's page); the user does the
  same from the website (site_api.py, the "picture" call);
* a super administrator may remove another administrator's (an unsuitable picture).
Pictures are shown only to signed-in administrators, users' only to a role that may see users."""
from __future__ import annotations

from . import pictures, security
from .app import App, HttpError, Reply, Req, route
from .cdn import FileStoreError

EXT = {"image/png": "png", "image/jpeg": "jpg"}
_ID = r"([a-z0-9][a-z0-9-]{0,40})"


def _store_error(exc: FileStoreError) -> HttpError:
    return HttpError(exc.status, str(exc), exc.code)


def save(app: App, kind: str, owner_id: str, image, by: str) -> str:
    """Check and keep a picture; returns its tag. The earlier one is removed from the CDN."""
    try:
        mime, data = pictures.parse(image)
    except pictures.PictureError as exc:
        raise HttpError(400, str(exc), "bad_picture") from None
    tag = pictures.tag(data)
    name = f"pictures/{kind}/{owner_id}-{tag}.{EXT[mime]}"
    old = app.store.picture(kind, owner_id)
    try:
        app.files.put(name, data, mime)
    except FileStoreError as exc:
        raise _store_error(exc) from None
    app.store.set_picture(kind, owner_id, mime, tag, name, len(data), by)
    if old and old["path"] != name:
        try:
            app.files.delete(old["path"])
        except FileStoreError:
            pass                    # the new picture is in place; an old file left behind costs little
    return tag


def remove(app: App, kind: str, owner_id: str) -> bool:
    old = app.store.picture(kind, owner_id)
    if not old:
        return False
    try:
        app.files.delete(old["path"])
    except FileStoreError as exc:
        raise _store_error(exc) from None
    app.store.remove_picture(kind, owner_id)
    return True


def forget(app: App, kind: str, owner_id: str) -> None:
    """Before an account is deleted: its picture file goes from the CDN too (the record goes with
    the account). Best effort: an account is deleted even when the CDN cannot be reached."""
    row = app.store.picture(kind, owner_id)
    if row:
        try:
            app.files.delete(row["path"])
        except FileStoreError:
            pass


def read(app: App, kind: str, owner_id: str) -> tuple[str, bytes, str] | None:
    """(content type, bytes, tag) of someone's picture, or None."""
    row = app.store.picture(kind, owner_id)
    if not row:
        return None
    try:
        return row["mime"], app.files.get(row["path"], row["mime"]), row["tag"]
    except FileStoreError as exc:
        if exc.code == "not_found":
            return None
        raise _store_error(exc) from None


@route("GET", f"/api/pictures/(admin|user)/{_ID}")
def picture_get(app: App, req: Req, kind: str, owner_id: str):
    if kind == "user" and not security.role_allows(req.admin["role"], "directory.read"):
        raise HttpError(403, "Your role does not allow this.", "forbidden")
    found = read(app, kind, owner_id)
    if not found:
        raise HttpError(404, "No picture.", "not_found")
    mime, data, tag = found
    return Reply(raw=data, content_type=mime, headers=[("Content-Disposition", "inline"), ("ETag", f'"{tag}"')])


@route("PUT", "/api/account/picture", account=True, action="account.picture")
def account_picture_put(app: App, req: Req):
    admin = req.admin
    tag = save(app, "admin", admin["id"], req.body.get("image"), admin["email"])
    app.log(req, "account.picture", "Changed their profile picture", target_type="admin", target_id=admin["id"],
            target_label=admin["email"])
    return {"picture": tag}


@route("DELETE", "/api/account/picture", account=True, action="account.picture")
def account_picture_delete(app: App, req: Req):
    admin = req.admin
    if remove(app, "admin", admin["id"]):
        app.log(req, "account.picture", "Removed their profile picture", target_type="admin", target_id=admin["id"],
                target_label=admin["email"])
    return {"picture": None}


@route("DELETE", f"/api/admins/{_ID}/picture", perm="admins.manage", action="admins.picture")
def admin_picture_delete(app: App, req: Req, admin_id: str):
    target = app.store.admin(admin_id)
    if not target:
        raise HttpError(404, "No such administrator.", "not_found")
    if remove(app, "admin", admin_id):
        app.log(req, "admins.picture", f"Removed the profile picture of {target['email']}", target_type="admin",
                target_id=admin_id, target_label=target["email"])
    return {"picture": None}


def _user(app: App, user_id: str) -> dict:
    user = app.store.user(user_id)
    if not user:
        raise HttpError(404, "No such user.", "not_found")
    return user


@route("PUT", f"/api/users/{_ID}/picture", perm="directory.write", action="users.picture")
def user_picture_put(app: App, req: Req, user_id: str):
    user = _user(app, user_id)
    tag = save(app, "user", user_id, req.body.get("image"), req.admin["email"])
    app.log(req, "users.picture", f"Changed the profile picture of {user['email'] or user['name']}",
            target_type="user", target_id=user_id, target_label=user["email"] or user["name"])
    return {"picture": tag}


@route("DELETE", f"/api/users/{_ID}/picture", perm="directory.write", action="users.picture")
def user_picture_delete(app: App, req: Req, user_id: str):
    user = _user(app, user_id)
    if remove(app, "user", user_id):
        app.log(req, "users.picture", f"Removed the profile picture of {user['email'] or user['name']}",
                target_type="user", target_id=user_id, target_label=user["email"] or user["name"])
    return {"picture": None}


@route("GET", "/api/settings/files", perm="settings.manage")
def files_status(app: App, req: Req):
    return {"files": app.files.status()}

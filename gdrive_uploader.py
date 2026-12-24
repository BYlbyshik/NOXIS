# -*- coding: utf-8 -*-
"""Google Drive upload helper.

Used by exporter and background uploader.

Notes:
  - Uploads without ZIP (preserves directory structure).
  - Uses OAuth desktop flow (credentials.json + token.json).
"""

from __future__ import annotations

import os


def try_upload_to_gdrive(local_path: str, folder_name: str = "TELEGRAM") -> bool:
    """Upload local file/dir to Google Drive into folder_name/<base_name>/..."""
    try:
        from googleapiclient.discovery import build
        from googleapiclient.http import MediaFileUpload
        from google.oauth2.credentials import Credentials
        from google_auth_oauthlib.flow import InstalledAppFlow
        from google.auth.transport.requests import Request
    except Exception:
        print("❗ Не установлены Google-библиотеки.")
        print("Установи зависимости:")
        print("  pip install --upgrade google-api-python-client google-auth-httplib2 google-auth-oauthlib")
        return False

    SCOPES = ["https://www.googleapis.com/auth/drive.file"]
    creds = None
    token_file = "token.json"
    cred_file = "credentials.json"

    try:
        if os.path.exists(token_file):
            creds = Credentials.from_authorized_user_file(token_file, SCOPES)
        if not creds or not creds.valid:
            if creds and creds.expired and creds.refresh_token:
                creds.refresh(Request())
            else:
                if not os.path.exists(cred_file):
                    print(f"❗ Не найден {cred_file}.")
                    print("Подготовь OAuth Client ID (Desktop app) и сохрани JSON рядом как credentials.json")
                    return False
                flow = InstalledAppFlow.from_client_secrets_file(cred_file, SCOPES)
                creds = flow.run_local_server(port=0)
            with open(token_file, "w", encoding="utf-8") as tf:
                tf.write(creds.to_json())

        service = build("drive", "v3", credentials=creds)

        # find/create root folder
        q = (
            f"name = '{folder_name}' and mimeType = 'application/vnd.google-apps.folder' "
            "and trashed = false"
        )
        resp = service.files().list(q=q, spaces="drive", fields="files(id, name)", pageSize=10).execute()
        files = resp.get("files", [])
        if files:
            folder_id = files[0]["id"]
        else:
            meta = {"name": folder_name, "mimeType": "application/vnd.google-apps.folder"}
            folder_id = service.files().create(body=meta, fields="id").execute()["id"]

        def _ensure_child_folder(parent_id: str, name: str) -> str:
            q = (
                f"name = '{name}' and mimeType = 'application/vnd.google-apps.folder' "
                f"and '{parent_id}' in parents and trashed = false"
            )
            r = service.files().list(q=q, spaces="drive", fields="files(id, name)", pageSize=10).execute()
            items = r.get("files", [])
            if items:
                return items[0]["id"]
            meta = {"name": name, "mimeType": "application/vnd.google-apps.folder", "parents": [parent_id]}
            return service.files().create(body=meta, fields="id").execute()["id"]

        def _ensure_chain(root_parent: str, rel_dir: str) -> str:
            if not rel_dir or rel_dir == "." or rel_dir.strip() == "":
                return root_parent
            cur = root_parent
            parts = [p for p in rel_dir.replace("\\", "/").split("/") if p]
            for name in parts:
                cur = _ensure_child_folder(cur, name)
            return cur

        base_name = os.path.basename(local_path.rstrip(os.sep))
        target_root = _ensure_child_folder(folder_id, base_name)

        if os.path.isdir(local_path):
            for root, _, files in os.walk(local_path):
                rel_dir = os.path.relpath(root, start=local_path)
                parent_for_files = _ensure_chain(target_root, rel_dir)
                for fn in files:
                    full = os.path.join(root, fn)
                    file_meta = {"name": fn, "parents": [parent_for_files]}
                    media = MediaFileUpload(full, resumable=True)
                    service.files().create(body=file_meta, media_body=media, fields="id").execute()
        else:
            file_meta = {"name": os.path.basename(local_path), "parents": [target_root]}
            media = MediaFileUpload(local_path, resumable=True)
            service.files().create(body=file_meta, media_body=media, fields="id").execute()

        print(f"✅ Отправлено на Google Drive → папка {folder_name}/{base_name}")
        return True
    except Exception as e:
        print(f"❗ Не удалось отправить на Google Drive: {str(e)[:200]}")
        return False

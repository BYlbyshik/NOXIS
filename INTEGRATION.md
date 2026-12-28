# NOXIS integration guide

Version 0.8.3 · Build 20261031.7

## Open NOXIS from another app

**Windows.** Right-click a file or folder in File Explorer and open the **NOXIS** submenu. You can encrypt items, open a container or embedded data, create a hidden container, or prepare a Messenger attachment. On Windows 11, you may need to select **Show more options** first. Older ZeroTrace applications keep their own menu registrations.

**Android.** Choose **Share → NOXIS** to set encryption options. Choose **Open with → NOXIS** to open a container or a supported image or video file. Android prompts you to save a modified file through its system picker. NOXIS leaves the original from the other app in place.

## Create a hidden container

A hidden container stores an encrypted archive inside an image or video. This guide calls that image or video the *carrier*.

1. Under **Integration** (`Интеграция`), select one PNG, JPEG, GIF, BMP, MP4, MOV, or M4V file. In Windows, you can also right-click the file and choose **NOXIS → Create hidden container** (`Создать скрытый контейнер`).
2. Select the primary key and compression settings. You can add a password. NOXIS creates a copy by default and asks for separate confirmation before replacing the original.
3. Open the new container. Use the add button, select a folder, or drag items into the file browser. You can assign additional passwords to individual files or folders.
4. To reopen the archive in Windows, right-click the carrier and choose **NOXIS → Open in NOXIS / hidden blocks** (`Открыть в NOXIS / скрытые блоки`). Your regular viewer can still display the image or play the video.
5. On Android, tap **Save** (`Сохранить`) after adding or removing files to write the changes to the carrier.

### What changes in the carrier

The file keeps its extension and visible content. Its size and modification time change.

| Format | Where NOXIS stores the archive |
| --- | --- |
| PNG | In a private ancillary chunk with a CRC. |
| MP4 and MOV | In a `free` atom. The media tracks stay intact. |
| JPEG, GIF, and BMP | After the original byte stream, which stays intact. |

NOXIS leaves unsupported file types, including plain text, unchanged. **Send the carrier as a file.** Saving it again, converting it, or sending it through an image optimizer may remove the container. A structural inspection can reveal the embedded archive. Its keys protect the contents.

The embedded archive uses the same NOXIS6 binary format as `.noxis` and `.noxisc`. Names and the index are encrypted. The temporary working copy of the archive stays encrypted until NOXIS removes it at the end of the operation. NOXIS verifies each write before an atomic replacement. A wrong password, disk error, or outside change leaves the previous carrier intact.

## Keys and compatibility

| Extension | Contents |
| --- | --- |
| `.noxis` | One file |
| `.noxisc` | A collection of files and folders |
| `.zerotrace` | A legacy file read by the older engine. Conversion creates a new file and keeps the original. |

Use the key from Settings or supply another key of 64 hexadecimal characters. The primary key reveals the item names. Files and folders with extra password protection also require those passwords to access their contents. Keep the keys and passwords you need. NOXIS cannot recover the contents without them.

NOXIS6 compresses data before encryption. It uses ChaCha20-Poly1305 for blocks up to 1 MiB, random per-file keys, an encrypted index, and scrypt for additional passwords. The format has not undergone an independent audit.

## Extract or share items

- Extraction checks integrity and destination paths. NOXIS skips existing output files and does not support links or junctions.
- On Windows, removing originals requires confirmation and full verification. Files that changed during the operation stay in place.
- Automatic opening is limited to common documents and media.
- The Messenger command prepares an attachment. You choose the recipient and decide when to send it.

## Verification for this build

The Windows test run covered 320 tests with one platform-specific skip. Other checks included preflight, HTTP authentication, CSRF handling, hidden containers, and browser layouts at 1,400 and 390 pixels.

Media checks compared decoded pixels for PNG, JPEG, GIF, and BMP files and compared MP4 tracks. The test suite also covered Linux environments with hard links disabled, incorrect passwords, corrupted files, failed atomic replacements, and Windows menu registration that preserves unrelated registry keys.

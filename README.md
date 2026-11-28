# ZipVault

**Extract huge `.zip` and `.zip64` files (10 GB – 100 GB+) without needing double disk space.**

---

## Why ZipVault Exists

Normally, if you have a **100 GB `.zip` file**, Windows needs **~200 GB of free space** to unzip it—100 GB for the `.zip` file plus 100 GB for the extracted folder.

**ZipVault solves this.** As soon as each file inside your `.zip` finishes extracting and passes CRC-32 verification, ZipVault **immediately shrinks and removes that file's space from the `.zip`**. When extraction finishes, the empty `.zip` is deleted automatically, leaving only your extracted folder.

> **Important before you start:**
> - ZipVault **shrinks and deletes the source `.zip` file** as it extracts. If you want to keep a backup copy of the `.zip`, copy it elsewhere first.
> - Works on **NTFS, exFAT, FAT32, and external USB drives**.
> - Supports standard **`.zip` and `.zip64`** archives (`Store` and `Deflate`, unencrypted, single-file archives—not split `.z01` volumes).
> - Your drive still needs enough free space for the **single largest file** inside the `.zip` (plus a small safety reserve, default `256 MB`), because ZipVault only shrinks the `.zip` after a file finishes extracting and passes CRC-32.

---

## First-Time Setup & How to Run

### Option 1: Download Prebuilt App (Easiest — Windows 10/11 64-bit)
No coding tools or .NET installation needed:
1. Go to the **[Latest Release](https://github.com/Krishpa4650G/ZipVault/releases/latest)** on GitHub.
2. Under **Assets**, download **`ZipVault.exe`**.
3. Double-click **`ZipVault.exe`** to start extracting.

### Option 2: Build & Launch from Source
**Requirements:** Windows 10 or Windows 11 (64-bit) and **.NET 10 SDK**.

Open PowerShell and run:

```powershell
git clone https://github.com/Krishpa4650G/ZipVault.git
cd ZipVault
dotnet publish src/ZipVault.App/ZipVault.App.csproj -c Release -o artifacts/publish
.\artifacts\publish\ZipVault.App.exe
```

Or run directly with the .NET CLI:

```powershell
dotnet run --project src/ZipVault.App/ZipVault.App.csproj -c Release
```

---

## Step-by-Step Guide (First-Time Users)

### Step 1: Choose Your `.zip` Archive
1. Open **ZipVault**.
2. **Drag and drop** your `.zip` file onto the highlighted **Step 1** box, or click **`Browse .zip`** to select it.
3. ZipVault automatically suggests a destination folder next to your archive.

### Step 2: Confirm Your Destination Folder
1. Check the highlighted **Step 2** box (**`Destination Folder`**).
2. Click **`Browse Folder`** if you want to extract somewhere else.

### Step 3: Check the Space Comparison Card
On the right (**`Space Comparison`**), ZipVault scans your `.zip` without modifying it and shows:
- **`Standard Unzip Required`** vs **`ZipVault Peak Headroom`** (and the green **`SAVES ...`** badge)
- **`Largest Single Entry`** and **`Drive Free Space`**
- Any safety warning (if the drive does not have enough free headroom, or if the archive is encrypted/unsupported).

### Step 4: Confirm & Extract
1. Tick the safety checkbox:
   > *I understand ZipVault shrinks and deletes the source .zip as files pass CRC-32 verification.*
2. Click **`Start Space-Saving Extract`**.
3. Watch **`ZIP SIZE REMAINING`** drop and **`SPACE RECLAIMED`** climb in real time!

---

## Pause, Cancel & Safe Resume
- **Pause / Resume:** Click **`Pause`** anytime to pause cleanly, then **`Resume`** to continue.
- **Cancel or Power Loss:** Click **`Cancel (Safe Resume)`** to stop safely. Already-extracted files stay in your destination folder, the remaining `.zip` stays intact, and a tiny recovery journal is saved in `%LocalAppData%\ZipVault\Journals\` (using **0 bytes** on your target drive).
- **Resuming Later:** Reopen ZipVault and click **`Resume`** in the yellow banner at the top.

---

## Settings & Activity Log
Click **`Settings & Log`** in the top-right corner to open the separate Settings & Log window, where you can:
- Change **`Safety Reserve Headroom (MB)`** (`128`, `256`, `512`, or `1024 MB`)
- Choose **`Existing File Conflict Policy`** (`Overwrite`, `SkipExisting`, `KeepBothRename`, or `PromptUser`)
- Toggle **`Open destination folder automatically when extraction finishes`**
- View live engine logs or click **`Export Diagnostics Log`** to save a `.txt` report

---

## Built-In Safety & Security Protections
- **CRC-32 Verification First:** Every file is written to a temporary `.zipvault-part` file, flushed to disk, and verified against its expected CRC-32 *before* the `.zip` is shrunk.
- **Path & Malware Guards:** Blocks ZIP-Slip path traversal (`../`), symbolic links/reparse points, NTFS Alternate Data Streams (`:`), and reserved Windows device names (`CON`, `NUL`, `COM1`, etc.).
- **Zip-Bomb & Limit Checks:** Blocks overlapping-entry Zip-Bombs, runtime decompression size mismatches, and files > 4 GB targeting FAT32 drives before touching the `.zip`.

---

## Running the Automated Test Suite

```powershell
dotnet test ZipVault.slnx -c Release
```

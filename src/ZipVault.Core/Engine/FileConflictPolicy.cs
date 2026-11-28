namespace ZipVault.Core.Engine;

/// <summary>
/// Policy controlling how pre-existing destination files are handled during extraction or resume.
/// </summary>
public enum FileConflictPolicy
{
    Overwrite,
    SkipExisting,
    KeepBothRename,
    PromptUser
}

/// <summary>
/// Concrete per-file decision when a destination path already exists.
/// </summary>
public enum ConflictResolution
{
    Overwrite,
    Skip,
    Rename
}

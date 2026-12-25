# Registered upgrade: PRoot installation compatibility

On the actual tablet, the candidate built successfully, but prior staged 0500 binaries failed identity verification: path 0700 vs descriptor 0500, then descriptor ctime_ns changed during SHA-256. The upstream Termux PRoot fake_id0 override_permissions implementation temporarily sets missing owner-read and owner-write bits via chmod and restores them later; it does nothing when the necessary bits are already set. Linux inode(7) specifies that chmod changes ctime. This mechanism explains the observations, although the exact installed PRoot revision was not independently established.

Sources:
- https://github.com/termux/proot/blob/master/src/extension/fake_id0/fake_id0.c#L2924-L3123
- https://man7.org/linux/man-pages/man7/inode.7.html#DESCRIPTION

The installer now stages owner-only 0700 in a new private directory, without chmod or overwrite of prior staged 0500 executables. The source is the exact clean cached candidate checked out and built offline. Source and copied binary are hashed using pinned descriptors, and all metadata fields including ctime must agree before and after; source and destination digests must match. The staged copy has one link, exact canonical path, owner-only permissions, and no special bits. No external user gains authority; the owner previously had authority to change its own file mode. This is a private installation artifact, not a sealed executable, and no runtime execution or authorization policy is changed.

Tests include source/staged digest match, stable rereads, mode and symbolic-link rejection, mutation and replacement rejection, prior 0500 preservation, and tampered-copy retry refusal. Desktop Linux CI does not itself establish PRoot compatibility; this remains contingent on tablet execution. If strict metadata checks still fail, stop and use a native Android installer rather than relaxing them.

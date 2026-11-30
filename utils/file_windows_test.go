package utils

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func setTestDACL(t *testing.T, path, sddl string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	acl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, acl, nil); err != nil {
		t.Fatal(err)
	}
}

func TestWindowsPrivateACLRepairsBroadDirectoryAndFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "agent")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "agent-endpoint.json")
	if err := os.WriteFile(file, []byte("secret"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{dir, file} {
		setTestDACL(t, path, "D:P(A;OICI;FA;;;WD)")
	}
	if err := EnsurePrivateDir(dir); err != nil {
		t.Fatal(err)
	}
	if err := EnsurePrivateFile(file); err != nil {
		t.Fatal(err)
	}
	_, owner, err := privateWindowsDescriptor(false)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{dir, file} {
		if _, err := verifyWindowsPath(path, owner, path == dir); err != nil {
			t.Fatalf("insecure ACL for %q: %v", path, err)
		}
	}
}

func TestWindowsPrivateFileCreatedWithoutInheritedACL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "identity.json")
	if err := CreatePrivateFile(path, []byte("secret")); err != nil {
		t.Fatal(err)
	}
	_, owner, err := privateWindowsDescriptor(false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifyWindowsPath(path, owner, false); err != nil {
		t.Fatal(err)
	}
	if err := CreatePrivateFile(path, []byte("replacement")); err == nil {
		t.Fatal("existing identity was overwritten")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "secret" {
		t.Fatalf("private file content changed: %q", data)
	}
}

func TestWindowsPrivateDirectoryRepairsMissingInheritance(t *testing.T) {
	_, user, err := privateWindowsDescriptor(true)
	if err != nil {
		t.Fatal(err)
	}
	for _, flags := range []string{"", "OI", "CI"} {
		t.Run("flags="+flags, func(t *testing.T) {
			dir := t.TempDir()
			setTestDACL(t, dir, fmt.Sprintf("D:P(A;%s;FA;;;%s)(A;%s;FA;;;SY)(A;%s;FA;;;BA)", flags, user.String(), flags, flags))
			if err := EnsurePrivateDir(dir); err != nil {
				t.Fatal(err)
			}
			actual, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
			if err != nil {
				t.Fatal(err)
			}
			acl, _, err := actual.DACL()
			if err != nil {
				t.Fatal(err)
			}
			if acl == nil || acl.AceCount == 0 {
				t.Fatal("directory has no inheritable permissions")
			}
			for i := uint32(0); i < uint32(acl.AceCount); i++ {
				var ace *windows.ACCESS_ALLOWED_ACE
				if err := windows.GetAce(acl, i, &ace); err != nil {
					t.Fatal(err)
				}
				if ace.Header.AceFlags&(windows.OBJECT_INHERIT_ACE|windows.CONTAINER_INHERIT_ACE) != windows.OBJECT_INHERIT_ACE|windows.CONTAINER_INHERIT_ACE {
					t.Fatal("directory permissions are not inherited by both files and directories")
				}
			}
		})
	}
}

func TestWindowsPrivateFilePreservesSafePermissionsAndOwner(t *testing.T) {
	path := filepath.Join(t.TempDir(), "identity.json")
	if err := CreatePrivateFile(path, []byte("secret")); err != nil {
		t.Fatal(err)
	}
	_, user, err := privateWindowsDescriptor(false)
	if err != nil {
		t.Fatal(err)
	}
	setTestDACL(t, path, fmt.Sprintf("D:P(A;;FR;;;%s)(A;;FA;;;SY)(A;;FA;;;BA)", user.String()))
	before, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	if err := EnsurePrivateFile(path); err != nil {
		t.Fatal(err)
	}
	after, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	if before.String() != after.String() {
		t.Fatal("safe permissions or ownership changed")
	}
}

func TestWindowsPrivatePathExcludesElevatedUser(t *testing.T) {
	token := windows.GetCurrentProcessToken()
	user, err := token.GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	if !token.IsElevated() || user.User.Sid.String() == localSystemSID {
		t.Skip("needs an elevated process that is not LocalSystem")
	}
	for _, userOwned := range []bool{false, true} {
		dir := filepath.Join(t.TempDir(), "agent")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if userOwned {
			sd, err := windows.SecurityDescriptorFromString(fmt.Sprintf("D:P(A;OICI;FA;;;%s)", user.User.Sid))
			if err != nil {
				t.Fatal(err)
			}
			acl, _, err := sd.DACL()
			if err != nil {
				t.Fatal(err)
			}
			if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
				windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
				user.User.Sid, nil, acl, nil); err != nil {
				t.Fatal(err)
			}
		}
		if err := EnsurePrivateDir(dir); err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(dir, "identity.json")
		if err := CreatePrivateFile(file, []byte("secret")); err != nil {
			t.Fatal(err)
		}
		for _, path := range []string{dir, file} {
			actual, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
				windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
			if err != nil {
				t.Fatal(err)
			}
			owner, _, err := actual.Owner()
			if err != nil {
				t.Fatal(err)
			}
			if owner.Equals(user.User.Sid) {
				t.Fatalf("%q (user-owned=%v) is owned by the user SID of an elevated process", path, userOwned)
			}
			acl, _, err := actual.DACL()
			if err != nil {
				t.Fatal(err)
			}
			for i := uint32(0); i < uint32(acl.AceCount); i++ {
				var ace *windows.ACCESS_ALLOWED_ACE
				if err := windows.GetAce(acl, i, &ace); err != nil {
					t.Fatal(err)
				}
				if (*windows.SID)(unsafe.Pointer(&ace.SidStart)).Equals(user.User.Sid) {
					t.Fatalf("%q (user-owned=%v) grants the user SID of an elevated process", path, userOwned)
				}
			}
		}
	}
}

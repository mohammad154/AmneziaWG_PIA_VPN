// SPDX-License-Identifier: MIT
// Package credentials stores an opt-in PIA login in the current Windows user's
// Credential Manager. It never stores an API token.
package credentials

import (
	"errors"
	"runtime"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	credTypeGeneric         = 1
	credPersistLocalMachine = 2 // persisted on this machine for this user; no roaming
	targetName              = "PIAAmneziaWGFinder/PIA"
	blobLimit               = 5 * 512
)

var (
	dll        = windows.NewLazySystemDLL("advapi32.dll")
	credRead   = dll.NewProc("CredReadW")
	credWrite  = dll.NewProc("CredWriteW")
	credDelete = dll.NewProc("CredDeleteW")
	credFree   = dll.NewProc("CredFree")
)

// Windows CREDENTIALW, including native pointer alignment.
type credential struct {
	flags, typ              uint32
	target, comment         *uint16
	lastWritten             windows.Filetime
	blobSize                uint32
	blob                    *byte
	persist, attributeCount uint32
	attributes              uintptr
	targetAlias, username   *uint16
}

func Load() (string, string, error) {
	var entry *credential
	target := windows.StringToUTF16Ptr(targetName)
	ok, _, err := credRead.Call(uintptr(unsafe.Pointer(target)), credTypeGeneric, 0, uintptr(unsafe.Pointer(&entry)))
	runtime.KeepAlive(target)
	if ok == 0 {
		if errors.Is(err, windows.ERROR_NOT_FOUND) {
			return "", "", nil
		}
		return "", "", errors.New("could not read Windows Credential Manager")
	}
	if entry == nil {
		return "", "", errors.New("invalid saved PIA credential")
	}
	defer credFree.Call(uintptr(unsafe.Pointer(entry)))
	if entry.username == nil || entry.blob == nil || entry.blobSize == 0 || entry.blobSize > blobLimit {
		return "", "", errors.New("invalid saved PIA credential")
	}
	blob := unsafe.Slice(entry.blob, entry.blobSize)
	defer clear(blob)
	if !utf8.Valid(blob) {
		return "", "", errors.New("invalid saved PIA credential")
	}
	return windows.UTF16PtrToString(entry.username), string(blob), nil
}

func Save(username, password string) error {
	if username == "" || password == "" || len(password) > blobLimit || !utf8.ValidString(password) {
		return errors.New("PIA credentials cannot be saved in Windows Credential Manager")
	}
	user, err := windows.UTF16PtrFromString(username)
	if err != nil {
		return errors.New("invalid PIA username")
	}
	blob := []byte(password)
	defer clear(blob)
	entry := credential{
		typ: credTypeGeneric, persist: credPersistLocalMachine,
		target: windows.StringToUTF16Ptr(targetName), username: user,
		blobSize: uint32(len(blob)), blob: &blob[0],
	}
	ok, _, _ := credWrite.Call(uintptr(unsafe.Pointer(&entry)), 0)
	runtime.KeepAlive(&entry)
	if ok == 0 {
		return errors.New("could not save login in Windows Credential Manager")
	}
	return nil
}

func Delete() error {
	target := windows.StringToUTF16Ptr(targetName)
	ok, _, err := credDelete.Call(uintptr(unsafe.Pointer(target)), credTypeGeneric, 0)
	runtime.KeepAlive(target)
	if ok == 0 && !errors.Is(err, windows.ERROR_NOT_FOUND) {
		return errors.New("could not remove saved login from Windows Credential Manager")
	}
	return nil
}

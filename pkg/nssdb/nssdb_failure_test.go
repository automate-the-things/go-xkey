// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package nssdb

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"database/sql"
	"encoding/asn1"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/pbkdf2"
)

// TestInitDir_MkdirFailure verifies InitDir reports a typed error when the
// target path cannot be created, instead of leaving the caller believing the
// browser trust store was initialized.
func TestInitDir_MkdirFailure(t *testing.T) {
	t.Parallel()

	blocker := filepath.Join(t.TempDir(), "not-a-directory")
	require.NoError(t, os.WriteFile(blocker, []byte("x"), 0600))

	err := InitDir(filepath.Join(blocker, "nssdb"))
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrInitDir)
}

// TestAddTrustedCA_CertDatabaseFailure verifies a failing cert9.db write is
// reported as ErrInsertCertificate. A silent failure here would leave the
// browser trusting nothing while the CLI reports success.
func TestAddTrustedCA_CertDatabaseFailure(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	w, err := NewWriter(dir)
	require.NoError(t, err)
	defer func() { _ = w.Close() }()

	// Break the certificate database underneath the writer.
	require.NoError(t, w.certDB.Close())

	err = w.AddTrustedCA(testCA(t), "xkey Test CA")
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrInsertCertificate)
}

// TestAddTrustedCA_KeyDatabaseFailure verifies a failing key4.db signature
// write is reported as ErrSignatureInsert. Without the PBMAC1 signatures NSS
// silently ignores the trust flags.
func TestAddTrustedCA_KeyDatabaseFailure(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	w, err := NewWriter(dir)
	require.NoError(t, err)
	defer func() { _ = w.Close() }()

	// Break only the key database: the certificate insert still succeeds.
	require.NoError(t, w.keyDB.Close())

	err = w.AddTrustedCA(testCA(t), "xkey Test CA")
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrSignatureInsert)
}

// TestAddTrustedCA_TrustInsertFailure verifies that a failure inserting the
// trust object specifically (the certificate object having already been
// inserted successfully) is reported as ErrInsertTrust, distinct from
// ErrInsertCertificate. A certificate object with no matching trust object
// is exactly the "shows up but is not trusted" defect this package exists
// to prevent, so the two failure modes must stay distinguishable.
//
// generateObjectID hands out (baseID, baseID+1) pairs from a package-level
// counter; reserving one id and pre-occupying baseID+1 of the *next* pair
// predicts the trust object's id and collides only that insert, leaving the
// certificate insert (baseID) untouched.
//
// Deliberately not t.Parallel(): the prediction only holds if nothing else
// calls the package-level generateObjectID counter between the reservation
// and AddTrustedCA's own call, which a concurrently running parallel test
// calling AddTrustedCA could do.
func TestAddTrustedCA_TrustInsertFailure(t *testing.T) {
	dir := t.TempDir()
	w, err := NewWriter(dir)
	require.NoError(t, err)
	defer func() { _ = w.Close() }()

	reserved := generateObjectID()
	predictedTrustID := reserved + 3 // next pair is (reserved+2, reserved+3)

	_, err = w.certDB.Exec("INSERT INTO nssPublic (id) VALUES (?)", predictedTrustID)
	require.NoError(t, err)

	err = w.AddTrustedCA(testCA(t), "xkey Test CA")
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrInsertTrust)
	assert.False(t, errors.Is(err, ErrInsertCertificate), "the certificate insert must have succeeded before the trust insert collided")
	assert.Zero(t, countRows(t, w.certDB, "nssPublic", "hex(a0) = '00000001'"), "a certificate without its trust object was left behind")
}

// TestAddTrustedCA_SignatureFailureLeavesNothing verifies that when a
// signature in key4.db cannot be written, neither the certificate, nor its
// trust object, nor an earlier signature stays.
func TestAddTrustedCA_SignatureFailureLeavesNothing(t *testing.T) {
	t.Parallel()

	w, err := NewWriter(t.TempDir())
	require.NoError(t, err)
	defer func() { require.NoError(t, w.Close()) }()

	_, err = w.keyDB.Exec(`CREATE TRIGGER refuse_fourth BEFORE INSERT ON metaData
		WHEN (SELECT count(*) FROM metaData WHERE id LIKE 'sig%') >= 3
		BEGIN SELECT RAISE(ABORT, 'insert refused'); END`)
	require.NoError(t, err)

	err = w.AddTrustedCA(testCA(t), "xkey Test CA")
	assert.ErrorIs(t, err, ErrSignatureInsert)
	assert.Zero(t, countRows(t, w.certDB, "nssPublic", "1"))
	assert.Zero(t, countRows(t, w.keyDB, "metaData", "id LIKE 'sig%'"))
}

// TestAddTrustedCA_CommitFailureLeavesNothing verifies that when cert9.db
// refuses the commit, the signatures already in key4.db are removed again. A
// deferred foreign key makes the commit fail, and not an insert.
func TestAddTrustedCA_CommitFailureLeavesNothing(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	w, err := NewWriter(dir)
	require.NoError(t, err)

	w.certDB.SetMaxOpenConns(1) // the pragma holds for one connection
	for _, stmt := range []string{
		"PRAGMA foreign_keys=ON",
		"CREATE TABLE parent (id INTEGER PRIMARY KEY)",
		"CREATE TABLE child (id REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED)",
		"CREATE TRIGGER orphan AFTER INSERT ON nssPublic BEGIN INSERT INTO child VALUES (1); END",
	} {
		_, err = w.certDB.Exec(stmt)
		require.NoError(t, err, stmt)
	}

	err = w.AddTrustedCA(testCA(t), "xkey Test CA")
	assert.ErrorIs(t, err, ErrCommitTx)
	assert.Zero(t, countRows(t, w.keyDB, "metaData", "id LIKE 'sig%'"))
	require.NoError(t, w.Close())

	db, err := sql.Open("sqlite", filepath.Join(dir, cert9DBFile))
	require.NoError(t, err)
	defer func() { require.NoError(t, db.Close()) }()
	assert.Zero(t, countRows(t, db, "nssPublic", "1"))
}

// TestAddTrustedCA_AfterCommitFailure verifies that a commit that fails, in
// either database, leaves no transaction open: the same Writer, on the same
// connection, then adds a certificate, and that one is the only one.
func TestAddTrustedCA_AfterCommitFailure(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		db    func(w *Writer) *sql.DB
		table string
		want  error
	}{
		"cert9.db": {func(w *Writer) *sql.DB { return w.certDB }, "nssPublic", ErrCommitTx},
		"key4.db":  {func(w *Writer) *sql.DB { return w.keyDB }, "metaData", ErrSignatureInsert},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			w, err := NewWriter(t.TempDir())
			require.NoError(t, err)
			defer func() { require.NoError(t, w.Close()) }()

			// One connection: a transaction that stays open would block or
			// spoil every later call.
			w.certDB.SetMaxOpenConns(1)
			w.keyDB.SetMaxOpenConns(1)
			for _, stmt := range []string{
				"PRAGMA foreign_keys=ON",
				"CREATE TABLE parent (id INTEGER PRIMARY KEY)",
				"CREATE TABLE child (id REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED)",
				"CREATE TRIGGER orphan AFTER INSERT ON " + tc.table + " BEGIN INSERT INTO child VALUES (1); END",
			} {
				_, err = tc.db(w).Exec(stmt)
				require.NoError(t, err, stmt)
			}

			err = w.AddTrustedCA(testCA(t), "xkey refused")
			require.ErrorIs(t, err, tc.want)
			require.ErrorContains(t, err, "FOREIGN KEY")
			assert.Zero(t, countRows(t, w.certDB, "nssPublic", "1"))
			assert.Zero(t, countRows(t, w.keyDB, "metaData", "id LIKE 'sig%'"))

			_, err = tc.db(w).Exec("DROP TRIGGER orphan")
			require.NoError(t, err)
			require.NoError(t, w.AddTrustedCA(testCA(t), "xkey added"))

			assert.Equal(t, 1, countRows(t, w.certDB, "nssPublic", "hex(a0) = '00000001'"))
			assert.Equal(t, 1, countRows(t, w.certDB, "nssPublic", "a3 = CAST('xkey added' AS BLOB)"))
			assert.Equal(t, 2, countRows(t, w.certDB, "nssPublic", "1"), "a certificate and its trust object")
		})
	}
}

// TestRemoveByPrefix_DatabaseFailure verifies removal failures are surfaced,
// so a stale CA is never reported as revoked when it is still trusted.
func TestRemoveByPrefix_DatabaseFailure(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	w, err := NewWriter(dir)
	require.NoError(t, err)
	defer func() { _ = w.Close() }()

	require.NoError(t, w.AddTrustedCA(testCA(t), "xkey Test CA"))
	require.NoError(t, w.certDB.Close())

	assert.Error(t, w.RemoveByPrefix("xkey"))
}

// TestNewWriter_PasswordInitFailure verifies the constructor fails when the
// key4.db schema cannot hold the password entry, rather than returning a
// writer whose trust signatures would be unverifiable.
func TestNewWriter_PasswordInitFailure(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	// A key4.db that is a directory cannot be opened as a SQLite database.
	require.NoError(t, os.Mkdir(filepath.Join(dir, key4DBFile), 0700))

	w, err := NewWriter(dir)
	require.Error(t, err)
	assert.Nil(t, w)
}

// TestWriteTrustSignatures_SkipsUnparsableAttributeName verifies a
// malformed attribute name in the map is skipped rather than aborting the
// whole signature write — writeTrustSignatures is only ever called with
// buildTrustAttrs' own output in production, so this exercises the guard
// directly rather than relying on being able to smuggle a bad key through
// AddTrustedCA.
func TestWriteTrustSignatures_SkipsUnparsableAttributeName(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	w, err := NewWriter(dir)
	require.NoError(t, err)
	defer func() { _ = w.Close() }()

	err = w.writeTrustSignatures(1, map[string][]byte{"not-a-valid-attr-name": []byte("x")})
	assert.NoError(t, err, "an unparsable attribute name must be skipped, not fatal")
}

// TestCleanupSuffix verifies cleanupSuffix reports every non-nil cleanup
// error it is given rather than silently dropping any of them, and stays
// empty when cleanup fully succeeded.
func TestCleanupSuffix(t *testing.T) {
	t.Parallel()

	assert.Equal(t, "", cleanupSuffix(), "no cleanup calls means no suffix")
	assert.Equal(t, "", cleanupSuffix(nil, nil), "successful cleanup calls must not appear in the suffix")
	assert.Equal(t, " (cleanup: disk full)", cleanupSuffix(errors.New("disk full")))
	assert.Equal(t, " (cleanup: disk full; also busy)",
		cleanupSuffix(nil, errors.New("disk full"), errors.New("also busy")),
		"every non-nil cleanup error must be reported, not just the first")
}

func TestNSSDBTypedErrors(t *testing.T) {
	t.Parallel()

	cause := errors.New("disk full")

	detail := &DetailError{Err: ErrInsertCertificate, Detail: ": constraint failed"}
	assert.Equal(t, ErrInsertCertificate.Error()+": constraint failed", detail.Error())
	assert.ErrorIs(t, detail, ErrInsertCertificate)
	assert.NotErrorIs(t, detail, ErrInsertTrust)

	msg := &MessageError{Msg: "nssdb: unexpected attribute encoding"}
	assert.Equal(t, "nssdb: unexpected attribute encoding", msg.Error())
	assert.NotErrorIs(t, msg, cause)

	wrapped := &WrappedError{Msg: "write pkcs11.txt", Err: cause}
	assert.Equal(t, "write pkcs11.txt: disk full", wrapped.Error())
	assert.ErrorIs(t, wrapped, cause)
}

// TestInitDir_PKCS11TxtFailure verifies InitDir reports a typed error when
// pkcs11.txt cannot be written. Without it NSS never loads the database.
func TestInitDir_PKCS11TxtFailure(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	// Occupy pkcs11.txt with a directory so the file write fails for any user.
	require.NoError(t, os.Mkdir(filepath.Join(dir, pkcs11TxtFile), 0700))

	err := InitDir(dir)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrWritePKCS11Txt)
}

// TestNewWriter_CertSchemaCreationLocked verifies that a cert9.db whose file
// already exists in WAL mode but is held write-locked by another connection
// (rather than being wholly unopenable) fails schema creation with a typed
// error, rather than returning a Writer over a database with no schema.
func TestNewWriter_CertSchemaCreationLocked(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	certPath := filepath.Join(dir, cert9DBFile)

	blocker, err := sql.Open("sqlite", certPath)
	require.NoError(t, err)
	defer func() { _ = blocker.Close() }()

	// Put the file into WAL mode ahead of NewWriter so its own WAL pragma is
	// a same-mode no-op, then hold the write lock open so the CREATE TABLE
	// that follows collides with it instead.
	_, err = blocker.Exec("PRAGMA journal_mode=WAL")
	require.NoError(t, err)
	_, err = blocker.Exec("BEGIN IMMEDIATE")
	require.NoError(t, err)

	w, err := NewWriter(dir)
	require.Error(t, err)
	assert.Nil(t, w)
	assert.ErrorIs(t, err, ErrCreateSchema)
}

// TestNewWriter_KeySchemaCreationLocked mirrors
// TestNewWriter_CertSchemaCreationLocked for key4.db: a write lock held by
// another connection during schema creation is reported as a typed error.
func TestNewWriter_KeySchemaCreationLocked(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	keyPath := filepath.Join(dir, key4DBFile)

	blocker, err := sql.Open("sqlite", keyPath)
	require.NoError(t, err)
	defer func() { _ = blocker.Close() }()

	_, err = blocker.Exec("PRAGMA journal_mode=WAL")
	require.NoError(t, err)
	_, err = blocker.Exec("BEGIN IMMEDIATE")
	require.NoError(t, err)

	w, err := NewWriter(dir)
	require.Error(t, err)
	assert.Nil(t, w)
	assert.ErrorIs(t, err, ErrCreateSchema)
}

// TestNewWriter_CertDatabaseUnusable verifies an unusable cert9.db is reported
// at construction time rather than on the first write.
func TestNewWriter_CertDatabaseUnusable(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(dir, cert9DBFile), 0700))

	w, err := NewWriter(dir)
	require.Error(t, err)
	assert.Nil(t, w)
	assert.ErrorIs(t, err, ErrCreateSchema)
}

// seedDB runs stmts against the SQLite file at path before a Writer opens it,
// standing in for a database left behind by another NSS tool or an older
// xkey.
func seedDB(t *testing.T, path string, stmts ...string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	defer func() { require.NoError(t, db.Close()) }()
	for _, stmt := range stmts {
		_, err := db.Exec(stmt)
		require.NoError(t, err, stmt)
	}
}

// countRows returns the number of rows in table that match where.
func countRows(t *testing.T, db *sql.DB, table, where string) int {
	t.Helper()
	var n int
	require.NoError(t, db.QueryRow("SELECT count(*) FROM "+table+" WHERE "+where).Scan(&n))
	return n
}

// TestNewWriter_ForeignMetaDataTable verifies that a key4.db whose metaData
// table cannot hold the password entry fails NewWriter with ErrPasswordInit
// instead of returning a Writer that cannot sign trust objects.
func TestNewWriter_ForeignMetaDataTable(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	seedDB(t, filepath.Join(dir, key4DBFile), "CREATE TABLE metaData (id PRIMARY KEY, item1)")

	w, err := NewWriter(dir)
	require.Error(t, err)
	assert.Nil(t, w)
	assert.ErrorIs(t, err, ErrPasswordInit)
}

// TestNewWriter_KeepsPasswordRow verifies that a password row the writer
// cannot use is reported and left as it is. The keys in the database are
// encrypted under that row: replacing it makes them unreadable for good.
func TestNewWriter_KeepsPasswordRow(t *testing.T) {
	t.Parallel()

	for name, insert := range map[string]string{
		"null salt":  "INSERT INTO metaData (id, item1, item2) VALUES ('password', NULL, x'0102')",
		"empty salt": "INSERT INTO metaData (id, item1, item2) VALUES ('password', x'', x'0102')",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			keyPath := filepath.Join(dir, key4DBFile)
			seedDB(t, keyPath, key4Schema, insert)

			w, err := NewWriter(dir)
			require.Error(t, err)
			assert.Nil(t, w)
			assert.ErrorIs(t, err, ErrPasswordInit)

			db, err := sql.Open("sqlite", keyPath)
			require.NoError(t, err)
			defer func() { require.NoError(t, db.Close()) }()
			assert.Equal(t, 1, countRows(t, db, "metaData", "id = 'password' AND ifnull(length(item1), 0) = 0 AND item2 = x'0102'"))
		})
	}
}

// seedPassword creates a key4.db in dir, in the default journal mode, whose
// password entry holds the given salt and check value.
func seedPassword(t *testing.T, dir string, salt, entry []byte) {
	t.Helper()
	seedDB(t, filepath.Join(dir, key4DBFile), key4Schema,
		fmt.Sprintf("INSERT INTO metaData (id, item1, item2) VALUES ('password', x'%x', x'%x')", salt, entry))
}

// readFiles returns the content of every file in dir.
func readFiles(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	content := make(map[string][]byte)
	files, err := os.ReadDir(dir)
	require.NoError(t, err)
	for _, file := range files {
		data, err := os.ReadFile(filepath.Join(dir, file.Name()))
		require.NoError(t, err)
		content[file.Name()] = data
	}
	return content
}

// TestNewWriter_NonEmptyPassword verifies that a database protected by a
// password is refused with an error that says so, and that neither database
// file is changed.
func TestNewWriter_NonEmptyPassword(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	salt := []byte("0123456789abcdefghij")
	entry, err := buildPBES2PasswordEntry(deriveIntermediateKey(append(salt[:len(salt):len(salt)], "secret"...)))
	require.NoError(t, err)
	seedPassword(t, dir, salt, entry)
	seedDB(t, filepath.Join(dir, cert9DBFile), "CREATE TABLE other (id)")

	before := readFiles(t, dir)

	w, err := NewWriter(dir)
	if w != nil {
		require.NoError(t, w.Close())
	}
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrPasswordNotEmpty)

	assert.Equal(t, before, readFiles(t, dir), "NewWriter changed a file")

	assert.ErrorIs(t, InitDir(dir), ErrPasswordNotEmpty)
	assert.Equal(t, before, readFiles(t, dir), "InitDir changed a file")
}

// TestNewWriter_PasswordEntryCannotBeCreated verifies that a key4.db that
// refuses a new password entry fails NewWriter with ErrPasswordInit.
func TestNewWriter_PasswordEntryCannotBeCreated(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	seedDB(t, filepath.Join(dir, key4DBFile), key4Schema,
		"CREATE TRIGGER refuse_insert BEFORE INSERT ON metaData BEGIN SELECT RAISE(ABORT, 'insert refused'); END")

	w, err := NewWriter(dir)
	assert.Nil(t, w)
	assert.ErrorIs(t, err, ErrPasswordInit)
}

// tripleDESEntry builds a password entry with the object identifier of the form
// NSS wrote before it used AES. The check value is not a real one: the writer
// must refuse the entry without decrypting it.
func tripleDESEntry(t *testing.T, params asn1.RawValue) []byte {
	t.Helper()
	var p passwordEntry
	p.AlgorithmID.OID = oidPBESHA1TripleDES
	p.AlgorithmID.Params = params
	p.Encrypted = make([]byte, 16)
	entry, err := asn1.Marshal(p)
	require.NoError(t, err)
	return entry
}

// tripleDESParams returns the parameters NSS wrote with a 3DES entry: a salt
// and an iteration count.
func tripleDESParams(t *testing.T) asn1.RawValue {
	t.Helper()
	params, err := asn1.Marshal(struct {
		Salt       []byte
		Iterations int
	}{[]byte("entry-salt"), 1})
	require.NoError(t, err)
	return asn1.RawValue{FullBytes: params}
}

// TestNewWriter_TripleDESPasswordEntry verifies that a database whose password
// entry has the old 3DES form is refused with an error that says so, and that
// no file in its directory is changed or added.
func TestNewWriter_TripleDESPasswordEntry(t *testing.T) {
	t.Parallel()

	for name, entry := range map[string][]byte{
		"with parameters":    tripleDESEntry(t, tripleDESParams(t)),
		"without parameters": tripleDESEntry(t, asn1.NullRawValue),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			seedPassword(t, dir, []byte("0123456789abcdefghij"), entry)
			seedDB(t, filepath.Join(dir, cert9DBFile), "CREATE TABLE other (id)")
			require.NoError(t, os.WriteFile(filepath.Join(dir, pkcs11TxtFile), []byte("name=module of the user\n"), 0600))
			before := readFiles(t, dir)

			w, err := NewWriter(dir)
			if w != nil {
				require.NoError(t, w.Close())
			}
			require.ErrorIs(t, err, ErrPasswordInit)
			assert.NotErrorIs(t, err, ErrPasswordNotEmpty)
			assert.ErrorContains(t, err, "old 3DES form")
			assert.ErrorContains(t, err, "not supported")
			assert.Equal(t, before, readFiles(t, dir), "NewWriter changed a file")

			require.ErrorIs(t, InitDir(dir), ErrPasswordInit)
			assert.Equal(t, before, readFiles(t, dir), "InitDir changed a file")
		})
	}
}

// TestCheckPasswordEntry verifies which password entries the writer accepts:
// the AES form, for the empty password only.
func TestCheckPasswordEntry(t *testing.T) {
	t.Parallel()

	key := deriveIntermediateKey([]byte("global-salt"))
	otherKey := deriveIntermediateKey([]byte("global-salt" + "secret"))

	// NSS stores a 14-byte IV and uses its DER encoding, 16 bytes, as the IV.
	shortIV := []byte("fourteen bytes")
	salt := []byte("entry-salt")
	block, err := aes.NewCipher(pbkdf2.Key(key, salt, 1, 32, sha256.New))
	require.NoError(t, err)
	encrypted := make([]byte, aes.BlockSize)
	cipher.NewCBCEncrypter(block, append([]byte{0x04, 0x0e}, shortIV...)).
		CryptBlocks(encrypted, pkcs7Pad([]byte("password-check"), aes.BlockSize))
	nssEntry, err := marshalPBES2(salt, shortIV, encrypted)
	require.NoError(t, err)

	otherEntry, err := buildPBES2PasswordEntry(otherKey)
	require.NoError(t, err)
	wrongIV, err := marshalPBES2(salt, []byte("short"), encrypted)
	require.NoError(t, err)
	wrongLength, err := marshalPBES2(salt, shortIV, encrypted[:5])
	require.NoError(t, err)

	withParams := func(oid asn1.ObjectIdentifier) []byte {
		var p passwordEntry
		p.AlgorithmID.OID = oid
		p.AlgorithmID.Params = asn1.NullRawValue
		entry, err := asn1.Marshal(p)
		require.NoError(t, err)
		return entry
	}

	for name, tc := range map[string]struct {
		entry []byte
		want  error
	}{
		"AES, empty password":           {nssEntry, nil},
		"AES, other password":           {otherEntry, ErrPasswordNotEmpty},
		"3DES with parameters":          {tripleDESEntry(t, tripleDESParams(t)), ErrPasswordInit},
		"no entry":                      {nil, ErrPasswordInit},
		"unknown algorithm":             {withParams(oidPBMAC1), ErrPasswordInit},
		"PBES2 without parameters":      {withParams(oidPBES2), ErrPasswordInit},
		"3DES without parameters":       {tripleDESEntry(t, asn1.NullRawValue), ErrPasswordInit},
		"PBES2 with a wrong IV":         {wrongIV, ErrPasswordInit},
		"check value of a wrong length": {wrongLength, ErrPasswordInit},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.ErrorIs(t, checkPasswordEntry(key, tc.entry), tc.want)
		})
	}
}

// TestPBES2Cipher_IterationCount verifies that an iteration count outside the
// limits is refused before a key is derived: the highest count would take
// minutes.
func TestPBES2Cipher_IterationCount(t *testing.T) {
	t.Parallel()

	key := deriveIntermediateKey([]byte("global-salt"))
	for _, tc := range []struct {
		count int
		want  error
	}{
		{-1, ErrPasswordInit},
		{0, ErrPasswordInit},
		{1, ErrPasswordNotEmpty},
		{10000, ErrPasswordNotEmpty},
		{maxPBKDF2Iterations, ErrPasswordNotEmpty},
		{maxPBKDF2Iterations + 1, ErrPasswordInit},
		{math.MaxInt32, ErrPasswordInit},
	} {
		t.Run(strconv.Itoa(tc.count), func(t *testing.T) {
			t.Parallel()

			params := pbes2InnerParams{
				KDF: pbkdf2Params{OID: oidPBKDF2, Params: pbkdf2InnerParams{
					Salt:       []byte("entry-salt"),
					Iterations: tc.count,
					KeyLength:  32,
					PRF:        algorithmOID{OID: oidHMACWithSHA256},
				}},
				Encryption: encryptionParams{OID: oidAES256CBC, IV: make([]byte, aes.BlockSize)},
			}
			// The check value is zeros, so an accepted count ends at the
			// comparison with ErrPasswordNotEmpty.
			entry, err := asn1.Marshal(pbes2Params{
				AlgorithmID: pbes2AlgorithmID{OID: oidPBES2, Params: params},
				Encrypted:   make([]byte, aes.BlockSize),
			})
			require.NoError(t, err)

			start := time.Now()
			err = checkPasswordEntry(key, entry)
			assert.ErrorIs(t, err, tc.want)
			if errors.Is(tc.want, ErrPasswordInit) {
				assert.ErrorContains(t, err, "iteration count")
				assert.Less(t, time.Since(start), 5*time.Second)
			}
		})
	}
}

// TestNewWriter_KeyDatabaseNotSQLite verifies that a key4.db that is no
// database is reported and left as it is.
func TestNewWriter_KeyDatabaseNotSQLite(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	keyPath := filepath.Join(dir, key4DBFile)
	content := bytes.Repeat([]byte("not a database\n"), 100)
	require.NoError(t, os.WriteFile(keyPath, content, 0600))

	w, err := NewWriter(dir)
	assert.Nil(t, w)
	assert.ErrorIs(t, err, ErrOpenDatabase)

	data, err := os.ReadFile(keyPath)
	require.NoError(t, err)
	assert.Equal(t, content, data)
}

// TestInitDir_UnusableDatabase verifies that InitDir reports the Writer's
// error when the directory already holds a cert9.db it cannot open.
func TestInitDir_UnusableDatabase(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(dir, cert9DBFile), 0700))

	err := InitDir(dir)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrCreateSchema)
	assert.NoFileExists(t, filepath.Join(dir, pkcs11TxtFile))
}

// TestInitDir_KeepsModuleList verifies that a pkcs11.txt with a module of the
// user is the same file, byte for byte, after an InitDir that succeeds and
// after one that fails.
func TestInitDir_KeepsModuleList(t *testing.T) {
	t.Parallel()

	modules := []byte(pkcs11TxtContent + "\nlibrary=/usr/lib/opensc-pkcs11.so\nname=Card of the user\n")
	for name, tc := range map[string]struct {
		prepare func(t *testing.T, dir string)
		want    error
	}{
		"new databases": {func(*testing.T, string) {}, nil},
		"databases already there": {func(t *testing.T, dir string) {
			w, err := NewWriter(dir)
			require.NoError(t, err)
			require.NoError(t, w.Close())
		}, nil},
		"cert9.db cannot be opened": {func(t *testing.T, dir string) {
			require.NoError(t, os.Mkdir(filepath.Join(dir, cert9DBFile), 0700))
		}, ErrCreateSchema},
		"key4.db cannot be opened": {func(t *testing.T, dir string) {
			require.NoError(t, os.Mkdir(filepath.Join(dir, key4DBFile), 0700))
		}, ErrOpenDatabase},
		"password entry is refused": {func(t *testing.T, dir string) {
			seedPassword(t, dir, []byte("0123456789abcdefghij"), nil)
		}, ErrPasswordInit},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			path := filepath.Join(dir, pkcs11TxtFile)
			require.NoError(t, os.WriteFile(path, modules, 0600))
			tc.prepare(t, dir)

			assert.ErrorIs(t, InitDir(dir), tc.want)

			got, err := os.ReadFile(path)
			require.NoError(t, err)
			assert.Equal(t, modules, got)
		})
	}
}

// TestAddTrustedCA_NilSerial verifies that a certificate without a serial
// number is rejected with ErrSerialEncode before anything is written.
func TestAddTrustedCA_NilSerial(t *testing.T) {
	t.Parallel()

	w, err := NewWriter(t.TempDir())
	require.NoError(t, err)
	defer func() { require.NoError(t, w.Close()) }()

	cert := testCA(t)
	cert.SerialNumber = nil

	err = w.AddTrustedCA(cert, "xkey No Serial")
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrSerialEncode)
	assert.Zero(t, countRows(t, w.certDB, "nssPublic", "1"))
}

// TestRemoveByPrefix_TrustQueryFailure verifies that a cert9.db whose
// nssPublic table lacks the object-class column fails the trust lookup with
// ErrRemoveTrust and leaves the matching certificate in place.
func TestRemoveByPrefix_TrustQueryFailure(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	seedDB(t, filepath.Join(dir, cert9DBFile),
		"CREATE TABLE nssPublic (id PRIMARY KEY, a3, a81, a82, a101, a102)",
		"INSERT INTO nssPublic (id, a3, a81, a82) VALUES (1, CAST('xkey CA' AS BLOB), x'01', x'02')",
	)

	w, err := NewWriter(dir)
	require.NoError(t, err)
	defer func() { require.NoError(t, w.Close()) }()

	err = w.RemoveByPrefix("xkey")
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrRemoveTrust)
	assert.Equal(t, 1, countRows(t, w.certDB, "nssPublic", "id = 1"))
}

// TestRemoveByPrefix_UnscannableCertificateID verifies that a matching
// certificate row whose id is not an integer fails with ErrRemoveCertificate.
func TestRemoveByPrefix_UnscannableCertificateID(t *testing.T) {
	t.Parallel()

	w, err := NewWriter(t.TempDir())
	require.NoError(t, err)
	defer func() { require.NoError(t, w.Close()) }()

	_, err = w.certDB.Exec("INSERT INTO nssPublic (id, a3) VALUES ('not-a-number', CAST('xkey CA' AS BLOB))")
	require.NoError(t, err)

	err = w.RemoveByPrefix("xkey")
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrRemoveCertificate)
}

// TestRemoveByPrefix_UnscannableTrustID verifies that a trust object linked
// to a removed certificate whose id is not an integer fails with
// ErrRemoveTrust and deletes nothing.
func TestRemoveByPrefix_UnscannableTrustID(t *testing.T) {
	t.Parallel()

	w, err := NewWriter(t.TempDir())
	require.NoError(t, err)
	defer func() { require.NoError(t, w.Close()) }()

	require.NoError(t, w.AddTrustedCA(testCA(t), "xkey Test CA"))
	_, err = w.certDB.Exec("INSERT INTO nssPublic (id, a0, a81, a82) " +
		"SELECT 'bogus', a0, a81, a82 FROM nssPublic WHERE hex(a0) = 'CE534353'")
	require.NoError(t, err)

	err = w.RemoveByPrefix("xkey")
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrRemoveTrust)
	assert.Equal(t, 3, countRows(t, w.certDB, "nssPublic", "1"))
}

// TestRemoveByPrefix_DeleteRejected verifies that a cert9.db refusing the
// DELETE surfaces ErrRemoveCertificate and keeps both objects.
func TestRemoveByPrefix_DeleteRejected(t *testing.T) {
	t.Parallel()

	w, err := NewWriter(t.TempDir())
	require.NoError(t, err)
	defer func() { require.NoError(t, w.Close()) }()

	require.NoError(t, w.AddTrustedCA(testCA(t), "xkey Test CA"))
	_, err = w.certDB.Exec("CREATE TRIGGER keep BEFORE DELETE ON nssPublic BEGIN SELECT RAISE(ABORT, 'read-only'); END")
	require.NoError(t, err)

	err = w.RemoveByPrefix("xkey")
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrRemoveCertificate)
	assert.Equal(t, 2, countRows(t, w.certDB, "nssPublic", "1"))
}

// TestRemoveByPrefix_SignatureDeleteRejected verifies that a key4.db refusing
// to drop the trust signatures surfaces ErrRemoveTrust after the objects
// themselves are gone.
func TestRemoveByPrefix_SignatureDeleteRejected(t *testing.T) {
	t.Parallel()

	w, err := NewWriter(t.TempDir())
	require.NoError(t, err)
	defer func() { require.NoError(t, w.Close()) }()

	require.NoError(t, w.AddTrustedCA(testCA(t), "xkey Test CA"))
	_, err = w.keyDB.Exec("CREATE TRIGGER keep BEFORE DELETE ON metaData BEGIN SELECT RAISE(ABORT, 'read-only'); END")
	require.NoError(t, err)

	err = w.RemoveByPrefix("xkey")
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrRemoveTrust)
	assert.Zero(t, countRows(t, w.certDB, "nssPublic", "1"))
	assert.NotZero(t, countRows(t, w.keyDB, "metaData", "id LIKE 'sig_cert_%'"))
}

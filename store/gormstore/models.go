package gormstore

import (
	"time"

	"github.com/kartaladev/scrty/pkg/id"
)

// The models map the tables the migrate package creates, one struct per table.
// Nothing here creates or alters a table: no store calls AutoMigrate, and the
// schema is the migration's alone.
//
// Every column is named with an explicit column tag and every table with a
// TableName method, so a consumer's naming strategy never renames them. Every
// column carries its type, and none a default or an automatic time: gorm
// leaves a zero value out of an insert for a column with a default, and fills
// an automatic time itself, and either would store something other than the
// record the store was given. TestModels pins all of this against the
// migration file.
//
// An integer is an int64 whatever its column's width, so a value the column
// cannot hold is an error from PostgreSQL, never truncated in Go.
//
// Times are stored UTC, truncated to the microsecond (see storekit.Time), and
// a nullable time is a *time.Time, NULL for nil. A nullable identifier is an
// *id.ID, NULL for nil: id.ID itself writes the nil identifier as the all-zero
// UUID, not NULL, and cannot scan NULL.

// sessionRow is a row of the scrty_sessions table. The session identifier is never
// stored: IDDigest is its SHA-256, and ID a primary key the store mints.
type sessionRow struct {
	ID                    id.ID      `gorm:"column:id;type:uuid;primaryKey"`
	IDDigest              []byte     `gorm:"column:id_digest;type:bytea"`
	UserID                string     `gorm:"column:user_id;type:text"`
	CreatedAt             time.Time  `gorm:"column:created_at;type:timestamptz;autoCreateTime:false"`
	LastAccessedAt        time.Time  `gorm:"column:last_accessed_at;type:timestamptz"`
	IdleExpiresAt         time.Time  `gorm:"column:idle_expires_at;type:timestamptz"`
	AbsoluteExpiresAt     time.Time  `gorm:"column:absolute_expires_at;type:timestamptz"`
	FirstFactor           string     `gorm:"column:first_factor;type:text"`
	MFAState              int64      `gorm:"column:mfa_state;type:smallint"`
	MFASatisfiedAt        *time.Time `gorm:"column:mfa_satisfied_at;type:timestamptz"`
	PasswordChangePending bool       `gorm:"column:password_change_pending;type:boolean"`
	ExternalProvider      string     `gorm:"column:external_provider;type:text"`
	ExternalIssuer        string     `gorm:"column:external_issuer;type:text"`
	ExternalSessionID     string     `gorm:"column:external_session_id;type:text"`
	ExternalIDToken       string     `gorm:"column:external_id_token;type:text"`
	Data                  string     `gorm:"column:data;type:jsonb"`
	// EnrolmentOriginDeadline is NULL for a session not marked
	// enrolment-only, and EnrolmentGeneration NULL for one that has begun
	// no enrolment.
	EnrolmentOriginDeadline *time.Time `gorm:"column:enrolment_origin_deadline;type:timestamptz"`
	EnrolmentGeneration     *id.ID     `gorm:"column:enrolment_generation;type:uuid"`
	// RecoveredAt is NULL for a session no account recovery ever produced.
	RecoveredAt *time.Time `gorm:"column:recovered_at;type:timestamptz"`
	// MFAAtFirstFactor is written by the insert only; the update omits it.
	MFAAtFirstFactor bool `gorm:"column:mfa_at_first_factor;type:boolean"`
	// PersistentCookie marks that the sign-in's browser cookie persists. It is
	// written by the insert only; the update omits it. The column is
	// nullable, and NULL (a row written by SQL outside the library) reads as unset.
	PersistentCookie *bool `gorm:"column:persistent_cookie;type:boolean"`
	// FederatedAMR is the identity provider's asserted amr values as a JSON
	// array of strings, '[]' for none; FederatedACR is the asserted acr, ''
	// for none. Neither is sealed, and both are replaced by an update.
	FederatedAMR string `gorm:"column:federated_amr;type:jsonb"`
	FederatedACR string `gorm:"column:federated_acr;type:text"`
	// The family, supersession and presentation columns are written by the
	// insert, the supersession and the first presentation only; the update
	// omits them. Every store refuses a session with no family, and the
	// migration's column default gives a row written by older code a family of
	// its own. SupersededAt, AcceptUntil and SuccessorDigest are NULL for a
	// session never superseded, and FirstPresentedAt for one never presented.
	FamilyID         id.ID      `gorm:"column:family_id;type:uuid"`
	FamilyCreatedAt  time.Time  `gorm:"column:family_created_at;type:timestamptz"`
	SupersededAt     *time.Time `gorm:"column:superseded_at;type:timestamptz"`
	AcceptUntil      *time.Time `gorm:"column:accept_until;type:timestamptz"`
	SuccessorDigest  []byte     `gorm:"column:successor_digest;type:bytea"`
	FirstPresentedAt *time.Time `gorm:"column:first_presented_at;type:timestamptz"`
	// RetainUntil is how long a superseded session is kept for reuse
	// detection, NULL for none: a superseded row with none is judged by its
	// own deadlines. The insert and the supersession write it; the update
	// omits it.
	RetainUntil *time.Time `gorm:"column:retain_until;type:timestamptz"`
	// AuthenticatedAt is when the user last proved who they are, written by
	// the insert only; the update omits it.
	AuthenticatedAt time.Time `gorm:"column:authenticated_at;type:timestamptz"`
	// RotatedStrictly is the strict-rotation mark of the row's latest
	// supersession. It is read-only here ("->"): the supersession statement
	// alone writes it, and the insert leaves the column to its default, false.
	RotatedStrictly bool `gorm:"column:rotated_strictly;type:boolean;->"`
	// The sign-in columns are written by the insert only; the update omits
	// them. ClientIP is the client address, UserAgent the user agent,
	// BindingKind and BindingThumbprint the key binding, and CSRFToken the
	// token as the caller handed it (sealed, behind the session package's
	// decorator). Each is NULL for none.
	ClientIP          *string `gorm:"column:client_ip;type:text"`
	UserAgent         *string `gorm:"column:user_agent;type:text"`
	BindingKind       *string `gorm:"column:binding_kind;type:text"`
	BindingThumbprint *string `gorm:"column:binding_thumbprint;type:text"`
	CSRFToken         *string `gorm:"column:csrf_token;type:text"`
	// SelectedRole is the role the session's user chose to act as, NULL for
	// none. It is written on create only here ("<-:create"): the insert writes
	// it, a save omits it, and SelectRole's own statement alone updates it.
	SelectedRole *string `gorm:"column:selected_role;type:text;<-:create"`
}

// TableName is the scrty_sessions table the migration creates for sessions.
func (sessionRow) TableName() string { return "scrty_sessions" }

// oneTimeTokenRow is a row of the scrty_one_time_tokens table, keyed by the token's
// own identifier. A nil BindingHash is NULL, an unbound token; a nil
// ConsumedAt is an unspent one.
type oneTimeTokenRow struct {
	ID          id.ID      `gorm:"column:id;type:uuid;primaryKey"`
	Purpose     string     `gorm:"column:purpose;type:text"`
	Subject     string     `gorm:"column:subject;type:text"`
	SecretHash  []byte     `gorm:"column:secret_hash;type:bytea"`
	BindingHash []byte     `gorm:"column:binding_hash;type:bytea"`
	IssuedAt    time.Time  `gorm:"column:issued_at;type:timestamptz"`
	ExpiresAt   time.Time  `gorm:"column:expires_at;type:timestamptz"`
	ConsumedAt  *time.Time `gorm:"column:consumed_at;type:timestamptz"`
}

// TableName is the table the migration creates for one-time tokens.
func (oneTimeTokenRow) TableName() string { return "scrty_one_time_tokens" }

// loginAttemptRow is a row of the scrty_login_attempts table: one failure, keyed by
// an identifier the store mints, kept until RetainUntil. The model carries no
// default for RetainUntil, so an insert always writes the retention the store
// was given, never the column's default for writers that predate it.
type loginAttemptRow struct {
	ID          id.ID     `gorm:"column:id;type:uuid;primaryKey"`
	Username    string    `gorm:"column:username;type:text"`
	AttemptedAt time.Time `gorm:"column:attempted_at;type:timestamptz"`
	RetainUntil time.Time `gorm:"column:retain_until;type:timestamptz"`
}

// TableName is the table the migration creates for login attempts.
func (loginAttemptRow) TableName() string { return "scrty_login_attempts" }

// signingKeyRow is a row of the scrty_signing_keys table, keyed by a primary key the
// store mints and found by its kid. PrivateKey holds the sealed private
// material; PublicJWK is published and stored as given.
type signingKeyRow struct {
	ID         id.ID     `gorm:"column:id;type:uuid;primaryKey"`
	Kid        string    `gorm:"column:kid;type:text"`
	Alg        string    `gorm:"column:alg;type:text"`
	PrivateKey []byte    `gorm:"column:private_key;type:bytea"`
	PublicJWK  []byte    `gorm:"column:public_jwk;type:bytea"`
	CreatedAt  time.Time `gorm:"column:created_at;type:timestamptz;autoCreateTime:false"`
}

// TableName is the table the migration creates for signing keys.
func (signingKeyRow) TableName() string { return "scrty_signing_keys" }

// enrolmentRow is a row of the scrty_mfa_enrolments table, one per user, keyed by a
// primary key the store mints. Secret is the sealed secret, base64url-encoded;
// a nil ConfirmedAt is a pending enrolment. The enrolment path's fields are
// nullable: a nil Generation is an enrolment with no generation, which no
// conditional write matches; a nil DeviceProvenAt an unproven device; a nil
// EmailCode, the sealed code base64url-encoded, no outstanding code.
type enrolmentRow struct {
	ID                id.ID      `gorm:"column:id;type:uuid;primaryKey"`
	UserID            string     `gorm:"column:user_id;type:text"`
	Secret            string     `gorm:"column:secret;type:text"`
	ConfirmedAt       *time.Time `gorm:"column:confirmed_at;type:timestamptz"`
	LastStep          int64      `gorm:"column:last_step;type:bigint"`
	CreatedAt         time.Time  `gorm:"column:created_at;type:timestamptz;autoCreateTime:false"`
	Generation        *id.ID     `gorm:"column:generation;type:uuid"`
	DeviceProvenAt    *time.Time `gorm:"column:device_proven_at;type:timestamptz"`
	EmailCode         *string    `gorm:"column:email_code;type:text"`
	EmailCodeUntil    *time.Time `gorm:"column:email_code_until;type:timestamptz"`
	EmailCodeAttempts int64      `gorm:"column:email_code_attempts;type:integer"`
	VerifyAttempts    int64      `gorm:"column:verify_attempts;type:integer"`
	VerifyWindowUntil *time.Time `gorm:"column:verify_window_until;type:timestamptz"`
}

// TableName is the table the migration creates for MFA enrolments.
func (enrolmentRow) TableName() string { return "scrty_mfa_enrolments" }

// apiKeyRow is a row of the scrty_api_keys table, keyed by the key's own
// identifier. Scopes is a JSON array of strings; a nil time is NULL, absent.
type apiKeyRow struct {
	ID           id.ID      `gorm:"column:id;type:uuid;primaryKey"`
	UserID       string     `gorm:"column:user_id;type:text"`
	Name         string     `gorm:"column:name;type:text"`
	Scopes       string     `gorm:"column:scopes;type:jsonb"`
	SecretDigest []byte     `gorm:"column:secret_digest;type:bytea"`
	ExpiresAt    *time.Time `gorm:"column:expires_at;type:timestamptz"`
	RevokedAt    *time.Time `gorm:"column:revoked_at;type:timestamptz"`
	LastUsedAt   *time.Time `gorm:"column:last_used_at;type:timestamptz"`
	CreatedAt    time.Time  `gorm:"column:created_at;type:timestamptz;autoCreateTime:false"`
}

// TableName is the table the migration creates for API keys.
func (apiKeyRow) TableName() string { return "scrty_api_keys" }

// linkRow is a row of the scrty_oidc_links table, keyed by the link's own
// identifier and unique by provider, issuer and subject.
type linkRow struct {
	ID        id.ID     `gorm:"column:id;type:uuid;primaryKey"`
	Provider  string    `gorm:"column:provider;type:text"`
	Issuer    string    `gorm:"column:issuer;type:text"`
	Subject   string    `gorm:"column:subject;type:text"`
	UserID    string    `gorm:"column:user_id;type:text"`
	Username  string    `gorm:"column:username;type:text"`
	Email     string    `gorm:"column:email;type:text"`
	CreatedAt time.Time `gorm:"column:created_at;type:timestamptz;autoCreateTime:false"`
}

// TableName is the table the migration creates for OIDC links.
func (linkRow) TableName() string { return "scrty_oidc_links" }

// flowRow is a row of the scrty_oidc_flows table, keyed by a primary key the store
// mints and found by its handle. A nil CompletedAt is an uncompleted flow.
type flowRow struct {
	ID          id.ID      `gorm:"column:id;type:uuid;primaryKey"`
	Handle      string     `gorm:"column:handle;type:text"`
	Provider    string     `gorm:"column:provider;type:text"`
	State       string     `gorm:"column:state;type:text"`
	Nonce       string     `gorm:"column:nonce;type:text"`
	Verifier    string     `gorm:"column:verifier;type:text"`
	Next        string     `gorm:"column:next;type:text"`
	ExpiresAt   time.Time  `gorm:"column:expires_at;type:timestamptz"`
	CompletedAt *time.Time `gorm:"column:completed_at;type:timestamptz"`
	// HandoffChallenge is the handoff challenge the login started with, nil
	// (NULL) for none.
	HandoffChallenge *string `gorm:"column:handoff_challenge;type:text"`
}

// TableName is the table the migration creates for OIDC flows.
func (flowRow) TableName() string { return "scrty_oidc_flows" }

// handoffRow is a row of the scrty_oidc_handoffs table, keyed by the record's own
// identifier and found by its token id. A nil ConsumedAt is an unconsumed
// record.
type handoffRow struct {
	ID         id.ID      `gorm:"column:id;type:uuid;primaryKey"`
	TokenID    string     `gorm:"column:token_id;type:text"`
	SecretHash []byte     `gorm:"column:secret_hash;type:bytea"`
	UserID     string     `gorm:"column:user_id;type:text"`
	Provider   string     `gorm:"column:provider;type:text"`
	Issuer     string     `gorm:"column:issuer;type:text"`
	SessionID  string     `gorm:"column:session_id;type:text"`
	IDToken    string     `gorm:"column:id_token;type:text"`
	Next       string     `gorm:"column:next;type:text"`
	ExpiresAt  time.Time  `gorm:"column:expires_at;type:timestamptz"`
	CreatedAt  time.Time  `gorm:"column:created_at;type:timestamptz;autoCreateTime:false"`
	ConsumedAt *time.Time `gorm:"column:consumed_at;type:timestamptz"`
	// AMR is the provider's asserted amr values as a JSON array of strings,
	// '[]' for none; ACR is the asserted acr, '' for none. Neither is sealed.
	AMR string `gorm:"column:amr;type:jsonb"`
	ACR string `gorm:"column:acr;type:text"`
	// BindingKind and BindingDigest are the code's binding: "cookie" or
	// "verifier" and the digest it is bound to. Both are nil (NULL) on a row
	// stored before bindings existed, which reads back unbound.
	BindingKind   *string `gorm:"column:binding_kind;type:text"`
	BindingDigest []byte  `gorm:"column:binding_digest;type:bytea"`
}

// TableName is the table the migration creates for OIDC handoffs.
func (handoffRow) TableName() string { return "scrty_oidc_handoffs" }

// userRow is a row of the scrty_users table of the identity migration set, keyed by
// an identifier the identity store mints. Password is never NULL: a user with
// no credential stores an empty hash. A nil OrganizationID is no organization,
// and a nil PasswordChangedAt no recorded change. CreatedAt and UpdatedAt are
// the store clock's, never gorm's.
type userRow struct {
	ID                id.ID      `gorm:"column:id;type:uuid;primaryKey"`
	Name              string     `gorm:"column:name;type:text"`
	Username          string     `gorm:"column:username;type:text"`
	Password          []byte     `gorm:"column:password;type:bytea"`
	Active            bool       `gorm:"column:active;type:boolean"`
	Role              string     `gorm:"column:role;type:text"`
	OrganizationID    *id.ID     `gorm:"column:organization_id;type:uuid"`
	PasswordChangedAt *time.Time `gorm:"column:password_changed_at;type:timestamptz"`
	MFARequired       bool       `gorm:"column:mfa_required;type:boolean"`
	CreatedAt         time.Time  `gorm:"column:created_at;type:timestamptz;autoCreateTime:false"`
	UpdatedAt         time.Time  `gorm:"column:updated_at;type:timestamptz;autoUpdateTime:false"`
	// The administration columns are read-only here ("->"): no insert or update
	// of this store writes them, so each keeps what the migration gave it (NULL
	// for the email, its verification time, the time the email last changed and
	// the deletion time, 1 for the version) and a zero value is never written
	// over it. The administration store writes them by its own statements, never
	// through this model.
	Email           *string    `gorm:"column:email;type:text;->"`
	EmailVerifiedAt *time.Time `gorm:"column:email_verified_at;type:timestamptz;->"`
	EmailChangedAt  *time.Time `gorm:"column:email_changed_at;type:timestamptz;->"`
	DeletedAt       *time.Time `gorm:"column:deleted_at;type:timestamptz;->"`
	Version         int64      `gorm:"column:version;type:bigint;->"`
}

// TableName is the scrty_users table the identity migration creates for users.
func (userRow) TableName() string { return "scrty_users" }

// assignedRoleRow is a row of the scrty_assigned_roles table of the identity
// migration set: one role grant, keyed by its own identifier and ordered by
// Position, never by that identifier. A nil StartDate or ValidUntil is an
// open end of the grant's validity window.
type assignedRoleRow struct {
	ID         id.ID      `gorm:"column:id;type:uuid;primaryKey"`
	UserID     id.ID      `gorm:"column:user_id;type:uuid"`
	RoleName   string     `gorm:"column:role_name;type:text"`
	Position   int64      `gorm:"column:position;type:integer"`
	IsPrimary  bool       `gorm:"column:is_primary;type:boolean"`
	SuperRole  bool       `gorm:"column:super_role;type:boolean"`
	StartDate  *time.Time `gorm:"column:start_date;type:timestamptz"`
	ValidUntil *time.Time `gorm:"column:valid_until;type:timestamptz"`
	CreatedAt  time.Time  `gorm:"column:created_at;type:timestamptz;autoCreateTime:false"`
	UpdatedAt  time.Time  `gorm:"column:updated_at;type:timestamptz;autoUpdateTime:false"`
}

// TableName is the table the identity migration creates for role grants.
func (assignedRoleRow) TableName() string { return "scrty_assigned_roles" }

// recoveryCodeRow is a row of the scrty_recovery_codes table: one saved recovery
// code's hash, keyed by an identifier the store mints and found by its user
// and hash. A nil SpentAt is an unspent code. CreatedAt is the caller's,
// never gorm's.
type recoveryCodeRow struct {
	ID        id.ID      `gorm:"column:id;type:uuid;primaryKey"`
	UserID    string     `gorm:"column:user_id;type:text"`
	CodeHash  []byte     `gorm:"column:code_hash;type:bytea"`
	CreatedAt time.Time  `gorm:"column:created_at;type:timestamptz;autoCreateTime:false"`
	SpentAt   *time.Time `gorm:"column:spent_at;type:timestamptz"`
}

// TableName is the table the migration creates for saved recovery codes.
func (recoveryCodeRow) TableName() string { return "scrty_recovery_codes" }

// accountRecoveryRow is a row of the scrty_account_recoveries table, keyed by the
// record's own identifier. A nil CompletedAt or CancelledAt is a record not
// yet completed or cancelled. Proven and Reported hold the authenticator
// references as internal/pgschema writes them. SavedSpent carries no gorm
// default, so a false value is written, never left to the column's.
type accountRecoveryRow struct {
	ID          id.ID      `gorm:"column:id;type:uuid;primaryKey"`
	UserID      string     `gorm:"column:user_id;type:text"`
	StartedAt   time.Time  `gorm:"column:started_at;type:timestamptz"`
	NotBefore   time.Time  `gorm:"column:not_before;type:timestamptz"`
	CompletedAt *time.Time `gorm:"column:completed_at;type:timestamptz"`
	CancelledAt *time.Time `gorm:"column:cancelled_at;type:timestamptz"`
	Proven      string     `gorm:"column:proven;type:text"`
	Reported    string     `gorm:"column:reported;type:text"`
	SavedSpent  bool       `gorm:"column:saved_spent;type:boolean"`
}

// TableName is the table the migration creates for account recoveries.
func (accountRecoveryRow) TableName() string { return "scrty_account_recoveries" }

// passkeyCredentialRow is a row of the scrty_passkey_credentials table. The
// transports are one per line, the state and pending reasons are
// passkey.State and passkey.PendingReason as numbers, and EmailCode is the
// sealed code, base64url-encoded, NULL while none is outstanding.
type passkeyCredentialRow struct {
	ID                   id.ID      `gorm:"column:id;type:uuid;primaryKey"`
	UserID               string     `gorm:"column:user_id;type:text"`
	CredentialID         []byte     `gorm:"column:credential_id;type:bytea"`
	PublicKey            []byte     `gorm:"column:public_key;type:bytea"`
	SignCount            int64      `gorm:"column:sign_count;type:bigint"`
	BackupEligible       bool       `gorm:"column:backup_eligible;type:boolean"`
	BackupState          bool       `gorm:"column:backup_state;type:boolean"`
	Transports           string     `gorm:"column:transports;type:text"`
	AAGUID               []byte     `gorm:"column:aaguid;type:bytea"`
	AttestationFormat    *string    `gorm:"column:attestation_format;type:text"`
	AttestationStatement []byte     `gorm:"column:attestation_statement;type:bytea"`
	Name                 string     `gorm:"column:name;type:text"`
	CreatedAt            time.Time  `gorm:"column:created_at;type:timestamptz;autoCreateTime:false"`
	LastUsedAt           *time.Time `gorm:"column:last_used_at;type:timestamptz"`
	State                int64      `gorm:"column:state;type:smallint"`
	Pending              int64      `gorm:"column:pending;type:smallint"`
	EmailCode            *string    `gorm:"column:email_code;type:text"`
	EmailCodeExpiresAt   *time.Time `gorm:"column:email_code_expires_at;type:timestamptz"`
	EmailCodeAttempts    int64      `gorm:"column:email_code_attempts;type:smallint"`
}

// TableName is the table the migration creates for passkey credentials.
func (passkeyCredentialRow) TableName() string { return "scrty_passkey_credentials" }

// passkeyHandleRow is a row of the scrty_passkey_user_handles table.
type passkeyHandleRow struct {
	ID     id.ID  `gorm:"column:id;type:uuid;primaryKey"`
	UserID string `gorm:"column:user_id;type:text"`
	Handle []byte `gorm:"column:handle;type:bytea"`
}

// TableName is the table the migration creates for passkey user handles.
func (passkeyHandleRow) TableName() string { return "scrty_passkey_user_handles" }

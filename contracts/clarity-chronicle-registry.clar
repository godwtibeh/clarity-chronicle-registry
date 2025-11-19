;; compass-repository-conduit

;; Principal who deployed the contract
(define-constant system-controller tx-sender)

;; Total number of entries in the system
(define-data-var entry-counter uint u0)

;; Error codes for various failure scenarios
(define-constant ERR_ADMIN_ONLY (err u400))
(define-constant ERR_ENTRY_MISSING (err u401))
(define-constant ERR_ENTRY_EXISTS (err u402))
(define-constant ERR_SIZE_VIOLATION (err u403))
(define-constant ERR_METRIC_INVALID (err u404))
(define-constant ERR_FORBIDDEN (err u405))
(define-constant ERR_PRACTITIONER_INVALID (err u406))
(define-constant ERR_LABEL_INVALID (err u407))
(define-constant ERR_PRIVILEGE_INSUFFICIENT (err u408))

;; Storage for chronicle entries
(define-map chronicle-entries
  { entry-identifier: uint }
  {
    subject-descriptor: (string-ascii 64),
    supervising-principal: principal,
    magnitude-value: uint,
    initialization-height: uint,
    observation-details: (string-ascii 128),
    descriptor-labels: (list 10 (string-ascii 32))
  }
)

;; Storage for permission grants
(define-map permission-registry
  { entry-identifier: uint, principal-address: principal }
  { has-access: bool }
)

;; Modifies existing chronicle entry with new data
(define-public (revise-chronicle-entry 
  (entry-identifier uint)
  (revised-subject-descriptor (string-ascii 64))
  (revised-magnitude-value uint)
  (revised-observation-details (string-ascii 128))
  (revised-descriptor-labels (list 10 (string-ascii 32)))
)
  (let
    (
      (current-entry (unwrap! (map-get? chronicle-entries { entry-identifier: entry-identifier }) ERR_ENTRY_MISSING))
    )
    (asserts! (entry-in-storage? entry-identifier) ERR_ENTRY_MISSING)
    (asserts! (is-eq (get supervising-principal current-entry) tx-sender) ERR_FORBIDDEN)
    (asserts! (> (len revised-subject-descriptor) u0) ERR_SIZE_VIOLATION)
    (asserts! (< (len revised-subject-descriptor) u65) ERR_SIZE_VIOLATION)
    (asserts! (> revised-magnitude-value u0) ERR_METRIC_INVALID)
    (asserts! (< revised-magnitude-value u1000000000) ERR_METRIC_INVALID)
    (asserts! (> (len revised-observation-details) u0) ERR_SIZE_VIOLATION)
    (asserts! (< (len revised-observation-details) u129) ERR_SIZE_VIOLATION)
    (asserts! (descriptor-collection-valid? revised-descriptor-labels) ERR_LABEL_INVALID)

    (map-set chronicle-entries
      { entry-identifier: entry-identifier }
      (merge current-entry { 
        subject-descriptor: revised-subject-descriptor, 
        magnitude-value: revised-magnitude-value, 
        observation-details: revised-observation-details, 
        descriptor-labels: revised-descriptor-labels 
      })
    )
    (ok true)
  )
)

;; Transfers supervising authority to different principal
(define-public (reassign-supervision (entry-identifier uint) (successor-principal principal))
  (let
    (
      (present-entry (unwrap! (map-get? chronicle-entries { entry-identifier: entry-identifier }) ERR_ENTRY_MISSING))
    )
    (asserts! (entry-in-storage? entry-identifier) ERR_ENTRY_MISSING)
    (asserts! (is-eq (get supervising-principal present-entry) tx-sender) ERR_FORBIDDEN)

    (map-set chronicle-entries
      { entry-identifier: entry-identifier }
      (merge present-entry { supervising-principal: successor-principal })
    )
    (ok true)
  )
)

;; Grants access permission to specified principal
(define-public (bestow-entry-permission (entry-identifier uint) (beneficiary-principal principal))
  (let
    (
      (entry-record (unwrap! (map-get? chronicle-entries { entry-identifier: entry-identifier }) ERR_ENTRY_MISSING))
    )
    (asserts! (is-eq (get supervising-principal entry-record) tx-sender) ERR_FORBIDDEN)

    (ok true)
  )
)

;; Revokes access permission from specified principal
(define-public (revoke-entry-permission (entry-identifier uint) (target-principal principal))
  (let
    (
      (entry-record (unwrap! (map-get? chronicle-entries { entry-identifier: entry-identifier }) ERR_ENTRY_MISSING))
    )
    (asserts! (is-eq (get supervising-principal entry-record) tx-sender) ERR_FORBIDDEN)

    (ok true)
  )
)

;; Verifies principal authority across multiple entries
(define-public (authenticate-principal-authority 
  (principal-address principal) 
  (entry-identifiers (list 10 uint))
  (threshold-requirement uint)
)
  (let
    (
      (authorization-tally (fold accumulate-principal-entries entry-identifiers u0))
      (entries-examined (len entry-identifiers))
    )
    (asserts! (> (len entry-identifiers) u0) ERR_SIZE_VIOLATION)
    (asserts! (<= (len entry-identifiers) u10) ERR_SIZE_VIOLATION)
    (asserts! (> threshold-requirement u0) ERR_METRIC_INVALID)
    (asserts! (<= threshold-requirement (len entry-identifiers)) ERR_METRIC_INVALID)
    (asserts! (or
      (is-eq tx-sender principal-address)
      (is-eq tx-sender system-controller)
    ) ERR_FORBIDDEN)
    (asserts! (>= authorization-tally threshold-requirement) ERR_PRACTITIONER_INVALID)

    (ok {
      physician: principal-address,
      authorized-records: authorization-tally,
      total-records-checked: entries-examined,
      authority-percentage: (/ (* authorization-tally u100) entries-examined),
      validation-block: block-height
    })
  )
)


;; Validates individual descriptor label format
(define-private (descriptor-format-valid? (descriptor (string-ascii 32)))
  (and 
    (> (len descriptor) u0)
    (< (len descriptor) u33)
  )
)

;; Validates complete list of descriptor labels
(define-private (descriptor-collection-valid? (descriptors (list 10 (string-ascii 32))))
  (and
    (> (len descriptors) u0)
    (<= (len descriptors) u10)
    (is-eq (len (filter descriptor-format-valid? descriptors)) (len descriptors))
  )
)

;; Checks if entry exists in storage
(define-private (entry-in-storage? (entry-identifier uint))
  (is-some (map-get? chronicle-entries { entry-identifier: entry-identifier }))
)

;; Retrieves magnitude value for given entry
(define-private (fetch-entry-magnitude (entry-identifier uint))
  (default-to u0
    (get magnitude-value
      (map-get? chronicle-entries { entry-identifier: entry-identifier })
    )
  )
)

;; Accumulates count of entries for calling principal
(define-private (accumulate-principal-entries (entry-identifier uint) (accumulator uint))
  (match (map-get? chronicle-entries { entry-identifier: entry-identifier })
    entry-record
      (if (is-eq (get supervising-principal entry-record) tx-sender)
        (+ accumulator u1)
        accumulator
      )
    accumulator
  )
)

;; Creates new chronicle entry in the system
(define-public (establish-chronicle-entry 
  (subject-descriptor (string-ascii 64))
  (magnitude-value uint)
  (observation-details (string-ascii 128))
  (descriptor-labels (list 10 (string-ascii 32)))
)
  (let
    (
      (fresh-identifier (+ (var-get entry-counter) u1))
    )
    (asserts! (> (len subject-descriptor) u0) ERR_SIZE_VIOLATION)
    (asserts! (< (len subject-descriptor) u65) ERR_SIZE_VIOLATION)
    (asserts! (> magnitude-value u0) ERR_METRIC_INVALID)
    (asserts! (< magnitude-value u1000000000) ERR_METRIC_INVALID)
    (asserts! (> (len observation-details) u0) ERR_SIZE_VIOLATION)
    (asserts! (< (len observation-details) u129) ERR_SIZE_VIOLATION)
    (asserts! (descriptor-collection-valid? descriptor-labels) ERR_LABEL_INVALID)

    (map-insert chronicle-entries
      { entry-identifier: fresh-identifier }
      {
        subject-descriptor: subject-descriptor,
        supervising-principal: tx-sender,
        magnitude-value: magnitude-value,
        initialization-height: block-height,
        observation-details: observation-details,
        descriptor-labels: descriptor-labels
      }
    )

    (map-insert permission-registry
      { entry-identifier: fresh-identifier, principal-address: tx-sender }
      { has-access: true }
    )

    (var-set entry-counter fresh-identifier)
    (ok fresh-identifier)
  )
)

;; Confirms entry integrity against expected parameters
(define-public (confirm-entry-integrity (entry-identifier uint) (anticipated-magnitude uint) (anticipated-principal principal))
  (let
    (
      (entry-record (unwrap! (map-get? chronicle-entries { entry-identifier: entry-identifier }) ERR_ENTRY_MISSING))
      (observed-magnitude (get magnitude-value entry-record))
      (observed-principal (get supervising-principal entry-record))
      (genesis-height (get initialization-height entry-record))
    )
    (asserts! (entry-in-storage? entry-identifier) ERR_ENTRY_MISSING)
    (asserts! (> anticipated-magnitude u0) ERR_METRIC_INVALID)
    (asserts! (< anticipated-magnitude u1000000000) ERR_METRIC_INVALID)
    (asserts! (is-eq observed-magnitude anticipated-magnitude) ERR_METRIC_INVALID)
    (asserts! (is-eq observed-principal anticipated-principal) ERR_PRACTITIONER_INVALID)
    (asserts! (>= genesis-height u1) ERR_SIZE_VIOLATION)
    (asserts! (or 
      (is-eq tx-sender observed-principal)
      (is-some (map-get? permission-registry { entry-identifier: entry-identifier, principal-address: tx-sender }))
    ) ERR_FORBIDDEN)

    (ok {
      verified: true,
      magnitude: observed-magnitude,
      physician: observed-principal,
      creation-block: genesis-height
    })
  )
)


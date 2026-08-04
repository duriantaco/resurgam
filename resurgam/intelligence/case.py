"""SQLite persistence for a versioned technical-intelligence case graph."""

from __future__ import annotations

import os
import re
import sqlite3
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from resurgam._json import canonical_json, stable_digest, strict_json_loads
from resurgam.intelligence.model import (
    DATABASE_SCHEMA_VERSION,
    SCHEMA_NAME,
    SCHEMA_VERSION,
    Claim,
    Coverage,
    Entity,
    Finding,
    Observation,
    Relationship,
    Subject,
)


DATABASE_NAME = "case.sqlite3"
_UNSAFE_SLUG = re.compile(r"[^a-z0-9]+")
_MAX_SLUG_LENGTH = 80
_LEGACY_DATABASE_SCHEMA_VERSION = 1
_KNOWLEDGE_EXPORT_SCHEMA = "resurgam.intelligence.knowledge.v1"
_LABEL_CLAIM_PREDICATE = "resurgam.entity.label"
_PROPERTY_CLAIM_PREDICATE = "resurgam.entity.property"
_RELATIONSHIP_CLAIM_PREFIX = "relationship."
_MAX_RELATIONSHIP_CLAIM_PROPERTIES_BYTES = 64 * 1024

_SCHEMA_STATEMENTS = (
    """
    CREATE TABLE schema_metadata (
        key TEXT PRIMARY KEY,
        value_json TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE entities (
        id TEXT PRIMARY KEY,
        kind TEXT NOT NULL,
        key TEXT NOT NULL,
        label TEXT NOT NULL,
        properties_json TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE observations (
        id TEXT PRIMARY KEY,
        collector TEXT NOT NULL,
        collector_version TEXT NOT NULL,
        mode TEXT NOT NULL,
        source_uri TEXT NOT NULL,
        retrieved_at TEXT NOT NULL,
        raw_sha256 TEXT NOT NULL,
        properties_json TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE relationships (
        id TEXT PRIMARY KEY,
        source_id TEXT NOT NULL,
        predicate TEXT NOT NULL,
        target_id TEXT NOT NULL,
        properties_json TEXT NOT NULL,
        FOREIGN KEY (source_id) REFERENCES entities(id)
            ON UPDATE RESTRICT ON DELETE RESTRICT,
        FOREIGN KEY (target_id) REFERENCES entities(id)
            ON UPDATE RESTRICT ON DELETE RESTRICT
    )
    """,
    """
    CREATE TABLE findings (
        id TEXT PRIMARY KEY,
        title TEXT NOT NULL,
        category TEXT NOT NULL,
        status TEXT NOT NULL,
        severity TEXT NOT NULL,
        details TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE entity_evidence (
        entity_id TEXT NOT NULL,
        observation_id TEXT NOT NULL,
        PRIMARY KEY (entity_id, observation_id),
        FOREIGN KEY (entity_id) REFERENCES entities(id)
            ON UPDATE RESTRICT ON DELETE RESTRICT,
        FOREIGN KEY (observation_id) REFERENCES observations(id)
            ON UPDATE RESTRICT ON DELETE RESTRICT
    )
    """,
    """
    CREATE TABLE relationship_evidence (
        relationship_id TEXT NOT NULL,
        observation_id TEXT NOT NULL,
        PRIMARY KEY (relationship_id, observation_id),
        FOREIGN KEY (relationship_id) REFERENCES relationships(id)
            ON UPDATE RESTRICT ON DELETE RESTRICT,
        FOREIGN KEY (observation_id) REFERENCES observations(id)
            ON UPDATE RESTRICT ON DELETE RESTRICT
    )
    """,
    """
    CREATE TABLE finding_entities (
        finding_id TEXT NOT NULL,
        entity_id TEXT NOT NULL,
        PRIMARY KEY (finding_id, entity_id),
        FOREIGN KEY (finding_id) REFERENCES findings(id)
            ON UPDATE RESTRICT ON DELETE CASCADE,
        FOREIGN KEY (entity_id) REFERENCES entities(id)
            ON UPDATE RESTRICT ON DELETE RESTRICT
    )
    """,
    """
    CREATE TABLE finding_evidence (
        finding_id TEXT NOT NULL,
        observation_id TEXT NOT NULL,
        PRIMARY KEY (finding_id, observation_id),
        FOREIGN KEY (finding_id) REFERENCES findings(id)
            ON UPDATE RESTRICT ON DELETE CASCADE,
        FOREIGN KEY (observation_id) REFERENCES observations(id)
            ON UPDATE RESTRICT ON DELETE RESTRICT
    )
    """,
    "CREATE INDEX relationships_source_idx ON relationships(source_id)",
    "CREATE INDEX relationships_target_idx ON relationships(target_id)",
    "CREATE INDEX relationships_predicate_idx ON relationships(predicate)",
    "CREATE INDEX entities_kind_idx ON entities(kind)",
    "CREATE INDEX observations_mode_idx ON observations(mode)",
    "CREATE INDEX findings_status_idx ON findings(status)",
    "CREATE INDEX findings_severity_idx ON findings(severity)",
)

_KNOWLEDGE_SCHEMA_STATEMENTS = (
    """
    CREATE TABLE subjects (
        id TEXT PRIMARY KEY,
        kind TEXT NOT NULL,
        key TEXT NOT NULL,
        UNIQUE (kind, key)
    )
    """,
    """
    CREATE TABLE subject_entities (
        subject_id TEXT NOT NULL,
        entity_id TEXT NOT NULL UNIQUE,
        PRIMARY KEY (subject_id, entity_id),
        FOREIGN KEY (subject_id) REFERENCES subjects(id)
            ON UPDATE RESTRICT ON DELETE RESTRICT,
        FOREIGN KEY (entity_id) REFERENCES entities(id)
            ON UPDATE RESTRICT ON DELETE RESTRICT
    )
    """,
    """
    CREATE TABLE claims (
        id TEXT PRIMARY KEY,
        subject_id TEXT NOT NULL,
        predicate TEXT NOT NULL,
        value_json TEXT NOT NULL,
        observed_at TEXT NOT NULL,
        basis TEXT NOT NULL,
        source_entity_id TEXT,
        qualifiers_json TEXT NOT NULL,
        FOREIGN KEY (subject_id) REFERENCES subjects(id)
            ON UPDATE RESTRICT ON DELETE RESTRICT,
        FOREIGN KEY (source_entity_id) REFERENCES entities(id)
            ON UPDATE RESTRICT ON DELETE RESTRICT
    )
    """,
    """
    CREATE TABLE claim_evidence (
        claim_id TEXT NOT NULL,
        observation_id TEXT NOT NULL,
        PRIMARY KEY (claim_id, observation_id),
        FOREIGN KEY (claim_id) REFERENCES claims(id)
            ON UPDATE RESTRICT ON DELETE RESTRICT,
        FOREIGN KEY (observation_id) REFERENCES observations(id)
            ON UPDATE RESTRICT ON DELETE RESTRICT
    )
    """,
    """
    CREATE TABLE coverage (
        id TEXT PRIMARY KEY,
        subject_id TEXT NOT NULL,
        capability TEXT NOT NULL,
        status TEXT NOT NULL,
        started_at TEXT NOT NULL,
        finished_at TEXT NOT NULL,
        scope_json TEXT NOT NULL,
        gaps_json TEXT NOT NULL,
        details TEXT NOT NULL,
        FOREIGN KEY (subject_id) REFERENCES subjects(id)
            ON UPDATE RESTRICT ON DELETE RESTRICT
    )
    """,
    """
    CREATE TABLE coverage_evidence (
        coverage_id TEXT NOT NULL,
        observation_id TEXT NOT NULL,
        PRIMARY KEY (coverage_id, observation_id),
        FOREIGN KEY (coverage_id) REFERENCES coverage(id)
            ON UPDATE RESTRICT ON DELETE RESTRICT,
        FOREIGN KEY (observation_id) REFERENCES observations(id)
            ON UPDATE RESTRICT ON DELETE RESTRICT
    )
    """,
    "CREATE INDEX subjects_kind_idx ON subjects(kind)",
    "CREATE INDEX claims_subject_idx ON claims(subject_id)",
    "CREATE INDEX claims_predicate_idx ON claims(predicate)",
    "CREATE INDEX claims_basis_idx ON claims(basis)",
    "CREATE INDEX claim_evidence_observation_idx ON claim_evidence(observation_id)",
    "CREATE INDEX coverage_subject_idx ON coverage(subject_id)",
    "CREATE INDEX coverage_capability_idx ON coverage(capability)",
    "CREATE INDEX coverage_status_idx ON coverage(status)",
    "CREATE INDEX coverage_evidence_observation_idx "
    "ON coverage_evidence(observation_id)",
)


class CaseReferenceError(ValueError):
    """A graph record referred to an entity or observation not in the case."""


class CaseIntegrityError(ValueError):
    """The stored schema or content did not satisfy the case contract."""


def safe_case_slug(value: str) -> str:
    """Return a deterministic, traversal-safe ASCII path component."""

    if not isinstance(value, str):
        raise TypeError("case_name must be a string")
    if not value.strip():
        raise ValueError("case_name cannot be empty")
    slug = _UNSAFE_SLUG.sub("-", value.casefold()).strip("-")
    if not slug:
        raise ValueError("case_name must contain an ASCII letter or digit")
    if len(slug) > _MAX_SLUG_LENGTH:
        digest = stable_digest({"case_name": value})[:12]
        prefix = slug[: _MAX_SLUG_LENGTH - len(digest) - 1].rstrip("-")
        slug = f"{prefix}-{digest}"
    return slug


class CaseStore:
    """A transactional, deterministic case graph rooted in one private directory."""

    def __init__(
        self,
        root: Path,
        slug: str,
        connection: sqlite3.Connection,
    ) -> None:
        self.root = root
        self.slug = slug
        self.database_path = root / DATABASE_NAME
        self._connection: sqlite3.Connection | None = connection
        self._transaction_depth = 0
        self._savepoint_sequence = 0

    @classmethod
    def create(
        cls,
        workspace: Path | str,
        case_name: str,
    ) -> "CaseStore":
        """Create a new case, failing if its safe case directory already exists."""

        slug = safe_case_slug(case_name)
        cases_root = _cases_root(workspace, create=True)
        root = cases_root / slug
        try:
            status = root.lstat()
        except FileNotFoundError:
            status = None
        if status is not None:
            if stat.S_ISLNK(status.st_mode):
                raise ValueError(f"case root cannot be a symlink: {root}")
            raise FileExistsError(f"case already exists: {root}")
        root.mkdir(mode=0o700)
        _verify_private_directory(root, "case root")

        database_path = root / DATABASE_NAME
        descriptor = _create_private_file(database_path)
        os.close(descriptor)
        connection: sqlite3.Connection | None = None
        try:
            connection = _connect(database_path)
            store = cls(root, slug, connection)
            store._initialise_schema()
            store._validate_schema()
            return store
        except BaseException:
            if connection is not None:
                connection.close()
            raise

    @classmethod
    def open(
        cls,
        workspace: Path | str,
        case_name: str,
    ) -> "CaseStore":
        """Open and validate an existing case."""

        slug = safe_case_slug(case_name)
        cases_root = _cases_root(workspace, create=False)
        root = cases_root / slug
        _verify_private_directory(root, "case root")
        database_path = root / DATABASE_NAME
        _verify_regular_file(database_path, "case database")
        os.chmod(database_path, 0o600, follow_symlinks=False)
        connection = _connect(database_path)
        try:
            store = cls(root, slug, connection)
            store._prepare_schema()
            store._validate_schema()
            return store
        except BaseException:
            connection.close()
            raise

    @property
    def schema_metadata(self) -> dict[str, Any]:
        connection = self._require_open()
        rows = connection.execute(
            "SELECT key, value_json FROM schema_metadata ORDER BY key"
        )
        return {
            str(row["key"]): strict_json_loads(str(row["value_json"])) for row in rows
        }

    @contextmanager
    def transaction(self) -> Iterator["CaseStore"]:
        """Run operations atomically; nested calls use SQLite savepoints."""

        connection = self._require_open()
        outermost = self._transaction_depth == 0
        savepoint: str | None = None
        if outermost:
            connection.execute("BEGIN IMMEDIATE")
        else:
            self._savepoint_sequence += 1
            savepoint = f"case_store_{self._savepoint_sequence}"
            connection.execute(f"SAVEPOINT {savepoint}")
        self._transaction_depth += 1
        try:
            yield self
        except BaseException:
            self._transaction_depth -= 1
            if outermost:
                connection.rollback()
            else:
                assert savepoint is not None
                connection.execute(f"ROLLBACK TO SAVEPOINT {savepoint}")
                connection.execute(f"RELEASE SAVEPOINT {savepoint}")
            raise
        else:
            self._transaction_depth -= 1
            if outermost:
                try:
                    connection.commit()
                except BaseException:
                    connection.rollback()
                    raise
            else:
                assert savepoint is not None
                connection.execute(f"RELEASE SAVEPOINT {savepoint}")

    def add_subject(self, subject: Subject) -> str:
        """Insert one stable subject without mutating an existing record."""

        if not isinstance(subject, Subject):
            raise TypeError("subject must be a Subject")
        with self.transaction():
            connection = self._require_open()
            existing = connection.execute(
                "SELECT id, kind, key FROM subjects WHERE id = ?",
                (subject.id,),
            ).fetchone()
            if existing is not None:
                _verify_subject_row(subject, existing)
                return subject.id
            try:
                connection.execute(
                    "INSERT INTO subjects (id, kind, key) VALUES (?, ?, ?)",
                    (subject.id, subject.kind, subject.key),
                )
            except sqlite3.IntegrityError as error:
                conflict = connection.execute(
                    "SELECT id, kind, key FROM subjects WHERE kind = ? AND key = ?",
                    (subject.kind, subject.key),
                ).fetchone()
                if conflict is None or str(conflict["id"]) != subject.id:
                    raise CaseIntegrityError(
                        "subject identity collides with different stored content"
                    ) from error
                _verify_subject_row(subject, conflict)
        return subject.id

    def get_subject(self, subject_id: str) -> Subject | None:
        row = (
            self._require_open()
            .execute(
                "SELECT id, kind, key FROM subjects WHERE id = ?",
                (subject_id,),
            )
            .fetchone()
        )
        if row is None:
            return None
        subject = Subject(kind=str(row["kind"]), key=str(row["key"]))
        _verify_stored_id(subject.id, str(row["id"]), "subject")
        return subject

    def list_subjects(self) -> tuple[Subject, ...]:
        identifiers = tuple(
            str(row["id"])
            for row in self._require_open().execute(
                "SELECT id FROM subjects ORDER BY id"
            )
        )
        records: list[Subject] = []
        for identifier in identifiers:
            subject = self.get_subject(identifier)
            if subject is None:
                raise CaseIntegrityError(
                    f"subject disappeared while listing: {identifier}"
                )
            records.append(subject)
        return tuple(records)

    def subject_for_entity(self, entity_id: str) -> Subject | None:
        row = (
            self._require_open()
            .execute(
                """
            SELECT subjects.id, subjects.kind, subjects.key
            FROM subject_entities
            JOIN subjects ON subjects.id = subject_entities.subject_id
            WHERE subject_entities.entity_id = ?
            """,
                (entity_id,),
            )
            .fetchone()
        )
        if row is None:
            return None
        subject = Subject(kind=str(row["kind"]), key=str(row["key"]))
        _verify_stored_id(subject.id, str(row["id"]), "subject")
        return subject

    def add_claim(self, claim: Claim) -> str:
        """Insert one immutable claim and its exact evidence bindings."""

        if not isinstance(claim, Claim):
            raise TypeError("claim must be a Claim")
        record = claim.to_dict()
        try:
            with self.transaction():
                connection = self._require_open()
                existing = connection.execute(
                    "SELECT id FROM claims WHERE id = ?",
                    (claim.id,),
                ).fetchone()
                if existing is not None:
                    stored = self.get_claim(claim.id)
                    if stored != claim:
                        raise CaseIntegrityError(
                            "claim identifier collides with different stored content"
                        )
                    return claim.id
                connection.execute(
                    """
                    INSERT INTO claims (
                        id,
                        subject_id,
                        predicate,
                        value_json,
                        observed_at,
                        basis,
                        source_entity_id,
                        qualifiers_json
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        claim.id,
                        claim.subject_id,
                        claim.predicate,
                        canonical_json(record["value"]),
                        claim.observed_at,
                        claim.basis,
                        claim.source_entity_id,
                        canonical_json(record["qualifiers"]),
                    ),
                )
                connection.executemany(
                    """
                    INSERT INTO claim_evidence (claim_id, observation_id)
                    VALUES (?, ?)
                    """,
                    (
                        (claim.id, observation_id)
                        for observation_id in claim.evidence_ids
                    ),
                )
        except sqlite3.IntegrityError as error:
            raise CaseReferenceError(
                "claims require an existing subject, source entity, and evidence"
            ) from error
        return claim.id

    def get_claim(self, claim_id: str) -> Claim | None:
        connection = self._require_open()
        row = connection.execute(
            "SELECT * FROM claims WHERE id = ?",
            (claim_id,),
        ).fetchone()
        if row is None:
            return None
        evidence_ids = tuple(
            str(item["observation_id"])
            for item in connection.execute(
                """
                SELECT observation_id
                FROM claim_evidence
                WHERE claim_id = ?
                ORDER BY observation_id
                """,
                (claim_id,),
            )
        )
        try:
            claim = Claim(
                subject_id=str(row["subject_id"]),
                predicate=str(row["predicate"]),
                value=_json_from_text(row["value_json"], "claim value"),
                observed_at=str(row["observed_at"]),
                evidence_ids=evidence_ids,
                basis=str(row["basis"]),  # type: ignore[arg-type]
                source_entity_id=(
                    None
                    if row["source_entity_id"] is None
                    else str(row["source_entity_id"])
                ),
                qualifiers=_object_from_json(
                    row["qualifiers_json"],
                    "claim qualifiers",
                ),
            )
        except (TypeError, ValueError) as error:
            raise CaseIntegrityError("stored claim is invalid") from error
        _verify_stored_id(claim.id, str(row["id"]), "claim")
        return claim

    def list_claims(self, *, subject_id: str | None = None) -> tuple[Claim, ...]:
        connection = self._require_open()
        if subject_id is None:
            rows = connection.execute("SELECT id FROM claims ORDER BY id")
        else:
            rows = connection.execute(
                "SELECT id FROM claims WHERE subject_id = ? ORDER BY id",
                (subject_id,),
            )
        identifiers = tuple(str(row["id"]) for row in rows)
        records: list[Claim] = []
        for identifier in identifiers:
            claim = self.get_claim(identifier)
            if claim is None:
                raise CaseIntegrityError(
                    f"claim disappeared while listing: {identifier}"
                )
            records.append(claim)
        return tuple(records)

    def subject_knowledge_counts(self, subject_id: str) -> dict[str, int]:
        """Return bounded-query preflight counts for one stable subject."""

        if not isinstance(subject_id, str) or not re.fullmatch(
            r"subject_[0-9a-f]{64}", subject_id
        ):
            raise ValueError("subject_id must be a deterministic subject identifier")
        connection = self._require_open()
        return {
            "claims": int(
                connection.execute(
                    "SELECT COUNT(*) FROM claims WHERE subject_id = ?",
                    (subject_id,),
                ).fetchone()[0]
            ),
            "coverage": int(
                connection.execute(
                    "SELECT COUNT(*) FROM coverage WHERE subject_id = ?",
                    (subject_id,),
                ).fetchone()[0]
            ),
            "entity_snapshots": int(
                connection.execute(
                    "SELECT COUNT(*) FROM subject_entities WHERE subject_id = ?",
                    (subject_id,),
                ).fetchone()[0]
            ),
        }

    def add_coverage(self, coverage: Coverage) -> str:
        """Insert one immutable bounded-coverage record."""

        if not isinstance(coverage, Coverage):
            raise TypeError("coverage must be Coverage")
        record = coverage.to_dict()
        try:
            with self.transaction():
                connection = self._require_open()
                existing = connection.execute(
                    "SELECT id FROM coverage WHERE id = ?",
                    (coverage.id,),
                ).fetchone()
                if existing is not None:
                    stored = self.get_coverage(coverage.id)
                    if stored != coverage:
                        raise CaseIntegrityError(
                            "coverage identifier collides with different stored content"
                        )
                    return coverage.id
                connection.execute(
                    """
                    INSERT INTO coverage (
                        id,
                        subject_id,
                        capability,
                        status,
                        started_at,
                        finished_at,
                        scope_json,
                        gaps_json,
                        details
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        coverage.id,
                        coverage.subject_id,
                        coverage.capability,
                        coverage.status,
                        coverage.started_at,
                        coverage.finished_at,
                        canonical_json(record["scope"]),
                        canonical_json(record["gaps"]),
                        coverage.details,
                    ),
                )
                connection.executemany(
                    """
                    INSERT INTO coverage_evidence (coverage_id, observation_id)
                    VALUES (?, ?)
                    """,
                    (
                        (coverage.id, observation_id)
                        for observation_id in coverage.evidence_ids
                    ),
                )
        except sqlite3.IntegrityError as error:
            raise CaseReferenceError(
                "coverage requires an existing subject and evidence"
            ) from error
        return coverage.id

    def get_coverage(self, coverage_id: str) -> Coverage | None:
        connection = self._require_open()
        row = connection.execute(
            "SELECT * FROM coverage WHERE id = ?",
            (coverage_id,),
        ).fetchone()
        if row is None:
            return None
        evidence_ids = tuple(
            str(item["observation_id"])
            for item in connection.execute(
                """
                SELECT observation_id
                FROM coverage_evidence
                WHERE coverage_id = ?
                ORDER BY observation_id
                """,
                (coverage_id,),
            )
        )
        try:
            gaps = _json_from_text(row["gaps_json"], "coverage gaps")
            if not isinstance(gaps, list):
                raise CaseIntegrityError("stored coverage gaps must be a JSON array")
            coverage = Coverage(
                subject_id=str(row["subject_id"]),
                capability=str(row["capability"]),
                status=str(row["status"]),  # type: ignore[arg-type]
                started_at=str(row["started_at"]),
                finished_at=str(row["finished_at"]),
                evidence_ids=evidence_ids,
                scope=_object_from_json(row["scope_json"], "coverage scope"),
                gaps=tuple(gaps),
                details=str(row["details"]),
            )
        except (TypeError, ValueError) as error:
            raise CaseIntegrityError("stored coverage is invalid") from error
        _verify_stored_id(coverage.id, str(row["id"]), "coverage")
        return coverage

    def list_coverage(
        self,
        *,
        subject_id: str | None = None,
    ) -> tuple[Coverage, ...]:
        connection = self._require_open()
        if subject_id is None:
            rows = connection.execute("SELECT id FROM coverage ORDER BY id")
        else:
            rows = connection.execute(
                "SELECT id FROM coverage WHERE subject_id = ? ORDER BY id",
                (subject_id,),
            )
        identifiers = tuple(str(row["id"]) for row in rows)
        records: list[Coverage] = []
        for identifier in identifiers:
            coverage = self.get_coverage(identifier)
            if coverage is None:
                raise CaseIntegrityError(
                    f"coverage disappeared while listing: {identifier}"
                )
            records.append(coverage)
        return tuple(records)

    def upsert_entity(self, entity: Entity) -> str:
        if not isinstance(entity, Entity):
            raise TypeError("entity must be an Entity")
        record = entity.to_dict()
        with self.transaction():
            connection = self._require_open()
            connection.execute(
                """
                INSERT INTO entities (id, kind, key, label, properties_json)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    kind = excluded.kind,
                    key = excluded.key,
                    label = excluded.label,
                    properties_json = excluded.properties_json
                """,
                (
                    entity.id,
                    entity.kind,
                    entity.key,
                    entity.label,
                    canonical_json(record["properties"]),
                ),
            )
            subject = Subject(entity.kind, entity.key)
            self.add_subject(subject)
            self._link_subject_entity(subject.id, entity.id)
        return entity.id

    def add_entity(self, entity: Entity) -> str:
        return self.upsert_entity(entity)

    def upsert_observation(self, observation: Observation) -> str:
        if not isinstance(observation, Observation):
            raise TypeError("observation must be an Observation")
        record = observation.to_dict()
        with self.transaction():
            self._require_open().execute(
                """
                INSERT INTO observations (
                    id,
                    collector,
                    collector_version,
                    mode,
                    source_uri,
                    retrieved_at,
                    raw_sha256,
                    properties_json
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    collector = excluded.collector,
                    collector_version = excluded.collector_version,
                    mode = excluded.mode,
                    source_uri = excluded.source_uri,
                    retrieved_at = excluded.retrieved_at,
                    raw_sha256 = excluded.raw_sha256,
                    properties_json = excluded.properties_json
                """,
                (
                    observation.id,
                    observation.collector,
                    observation.version,
                    observation.mode,
                    observation.source_uri,
                    observation.retrieved_at,
                    observation.raw_sha256,
                    canonical_json(record["properties"]),
                ),
            )
        return observation.id

    def add_observation(self, observation: Observation) -> str:
        return self.upsert_observation(observation)

    def upsert_relationship(self, relationship: Relationship) -> str:
        if not isinstance(relationship, Relationship):
            raise TypeError("relationship must be a Relationship")
        record = relationship.to_dict()
        try:
            with self.transaction():
                self._require_open().execute(
                    """
                    INSERT INTO relationships (
                        id,
                        source_id,
                        predicate,
                        target_id,
                        properties_json
                    )
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        source_id = excluded.source_id,
                        predicate = excluded.predicate,
                        target_id = excluded.target_id,
                        properties_json = excluded.properties_json
                    """,
                    (
                        relationship.id,
                        relationship.source_id,
                        relationship.predicate,
                        relationship.target_id,
                        canonical_json(record["properties"]),
                    ),
                )
        except sqlite3.IntegrityError as error:
            raise CaseReferenceError(
                "relationship source_id and target_id must exist in the case"
            ) from error
        return relationship.id

    def add_relationship(self, relationship: Relationship) -> str:
        return self.upsert_relationship(relationship)

    def upsert_finding(self, finding: Finding) -> str:
        if not isinstance(finding, Finding):
            raise TypeError("finding must be a Finding")
        try:
            with self.transaction():
                connection = self._require_open()
                connection.execute(
                    """
                    INSERT INTO findings (
                        id,
                        title,
                        category,
                        status,
                        severity,
                        details
                    )
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        title = excluded.title,
                        category = excluded.category,
                        status = excluded.status,
                        severity = excluded.severity,
                        details = excluded.details
                    """,
                    (
                        finding.id,
                        finding.title,
                        finding.category,
                        finding.status,
                        finding.severity,
                        finding.details,
                    ),
                )
                connection.execute(
                    "DELETE FROM finding_entities WHERE finding_id = ?",
                    (finding.id,),
                )
                connection.execute(
                    "DELETE FROM finding_evidence WHERE finding_id = ?",
                    (finding.id,),
                )
                connection.executemany(
                    """
                    INSERT INTO finding_entities (finding_id, entity_id)
                    VALUES (?, ?)
                    """,
                    ((finding.id, entity_id) for entity_id in finding.entity_ids),
                )
                connection.executemany(
                    """
                    INSERT INTO finding_evidence (
                        finding_id,
                        observation_id
                    )
                    VALUES (?, ?)
                    """,
                    ((finding.id, evidence_id) for evidence_id in finding.evidence_ids),
                )
        except sqlite3.IntegrityError as error:
            raise CaseReferenceError(
                "finding entity_ids and evidence_ids must exist in the case"
            ) from error
        return finding.id

    def add_finding(self, finding: Finding) -> str:
        return self.upsert_finding(finding)

    def link_entity_evidence(
        self,
        entity_id: str,
        observation_id: str,
    ) -> None:
        with self.transaction():
            self._link_evidence(
                "entity_evidence",
                "entity_id",
                entity_id,
                observation_id,
            )
            self._materialise_entity_snapshot_claims(
                entity_id,
                observation_id,
            )

    def link_relationship_evidence(
        self,
        relationship_id: str,
        observation_id: str,
    ) -> None:
        with self.transaction():
            self._link_evidence(
                "relationship_evidence",
                "relationship_id",
                relationship_id,
                observation_id,
            )
            self._materialise_relationship_claim(
                relationship_id,
                observation_id,
            )

    def get_entity(self, entity_id: str) -> Entity | None:
        row = (
            self._require_open()
            .execute(
                "SELECT * FROM entities WHERE id = ?",
                (entity_id,),
            )
            .fetchone()
        )
        if row is None:
            return None
        entity = Entity(
            kind=str(row["kind"]),
            key=str(row["key"]),
            label=str(row["label"]),
            properties=_properties_from_json(row["properties_json"]),
        )
        _verify_stored_id(entity.id, str(row["id"]), "entity")
        return entity

    def get_observation(self, observation_id: str) -> Observation | None:
        row = (
            self._require_open()
            .execute(
                "SELECT * FROM observations WHERE id = ?",
                (observation_id,),
            )
            .fetchone()
        )
        if row is None:
            return None
        observation = Observation(
            collector=str(row["collector"]),
            version=str(row["collector_version"]),
            mode=str(row["mode"]),  # type: ignore[arg-type]
            source_uri=str(row["source_uri"]),
            retrieved_at=str(row["retrieved_at"]),
            raw_sha256=str(row["raw_sha256"]),
            properties=_properties_from_json(row["properties_json"]),
        )
        _verify_stored_id(
            observation.id,
            str(row["id"]),
            "observation",
        )
        return observation

    def get_relationship(
        self,
        relationship_id: str,
    ) -> Relationship | None:
        row = (
            self._require_open()
            .execute(
                "SELECT * FROM relationships WHERE id = ?",
                (relationship_id,),
            )
            .fetchone()
        )
        if row is None:
            return None
        relationship = Relationship(
            source_id=str(row["source_id"]),
            predicate=str(row["predicate"]),
            target_id=str(row["target_id"]),
            properties=_properties_from_json(row["properties_json"]),
        )
        _verify_stored_id(
            relationship.id,
            str(row["id"]),
            "relationship",
        )
        return relationship

    def get_finding(self, finding_id: str) -> Finding | None:
        connection = self._require_open()
        row = connection.execute(
            "SELECT * FROM findings WHERE id = ?",
            (finding_id,),
        ).fetchone()
        if row is None:
            return None
        entity_ids = tuple(
            str(item["entity_id"])
            for item in connection.execute(
                """
                SELECT entity_id
                FROM finding_entities
                WHERE finding_id = ?
                ORDER BY entity_id
                """,
                (finding_id,),
            )
        )
        evidence_ids = tuple(
            str(item["observation_id"])
            for item in connection.execute(
                """
                SELECT observation_id
                FROM finding_evidence
                WHERE finding_id = ?
                ORDER BY observation_id
                """,
                (finding_id,),
            )
        )
        finding = Finding(
            title=str(row["title"]),
            category=str(row["category"]),
            status=str(row["status"]),  # type: ignore[arg-type]
            severity=str(row["severity"]),  # type: ignore[arg-type]
            entity_ids=entity_ids,
            evidence_ids=evidence_ids,
            details=str(row["details"]),
        )
        _verify_stored_id(finding.id, str(row["id"]), "finding")
        return finding

    def export_intelligence(self) -> dict[str, Any]:
        """Return stable subjects and immutable knowledge in deterministic order."""

        with self.transaction():
            connection = self._require_open()
            subjects = [item.to_dict() for item in self.list_subjects()]
            claims = [item.to_dict() for item in self.list_claims()]
            coverage = [item.to_dict() for item in self.list_coverage()]
            subject_entities = [
                {
                    "subject_id": str(row["subject_id"]),
                    "entity_id": str(row["entity_id"]),
                }
                for row in connection.execute(
                    """
                    SELECT subject_id, entity_id
                    FROM subject_entities
                    ORDER BY subject_id, entity_id
                    """
                )
            ]
            claim_evidence = [
                {
                    "claim_id": str(row["claim_id"]),
                    "evidence_id": str(row["observation_id"]),
                }
                for row in connection.execute(
                    """
                    SELECT claim_id, observation_id
                    FROM claim_evidence
                    ORDER BY claim_id, observation_id
                    """
                )
            ]
            coverage_evidence = [
                {
                    "coverage_id": str(row["coverage_id"]),
                    "evidence_id": str(row["observation_id"]),
                }
                for row in connection.execute(
                    """
                    SELECT coverage_id, observation_id
                    FROM coverage_evidence
                    ORDER BY coverage_id, observation_id
                    """
                )
            ]
        return {
            "schema_version": _KNOWLEDGE_EXPORT_SCHEMA,
            "case": {"slug": self.slug},
            "subjects": subjects,
            "claims": claims,
            "coverage": coverage,
            "links": {
                "subject_entities": subject_entities,
                "claim_evidence": claim_evidence,
                "coverage_evidence": coverage_evidence,
            },
        }

    def export_graph(self) -> dict[str, Any]:
        """Return the complete graph in deterministic ID order."""

        with self.transaction():
            connection = self._require_open()
            entities = [
                self._entity_record(row)
                for row in connection.execute("SELECT * FROM entities ORDER BY id")
            ]
            observations = [
                self._observation_record(row)
                for row in connection.execute("SELECT * FROM observations ORDER BY id")
            ]
            relationships = [
                self._relationship_record(row)
                for row in connection.execute("SELECT * FROM relationships ORDER BY id")
            ]
            finding_ids = [
                str(row["id"])
                for row in connection.execute("SELECT id FROM findings ORDER BY id")
            ]
            findings = []
            for finding_id in finding_ids:
                finding = self.get_finding(finding_id)
                if finding is None:
                    raise CaseIntegrityError(
                        f"finding disappeared during export: {finding_id}"
                    )
                findings.append(finding.to_dict())
            entity_evidence = [
                {
                    "entity_id": str(row["entity_id"]),
                    "evidence_id": str(row["observation_id"]),
                }
                for row in connection.execute(
                    """
                    SELECT entity_id, observation_id
                    FROM entity_evidence
                    ORDER BY entity_id, observation_id
                    """
                )
            ]
            relationship_evidence = [
                {
                    "relationship_id": str(row["relationship_id"]),
                    "evidence_id": str(row["observation_id"]),
                }
                for row in connection.execute(
                    """
                    SELECT relationship_id, observation_id
                    FROM relationship_evidence
                    ORDER BY relationship_id, observation_id
                    """
                )
            ]
        return {
            "schema": {
                "name": SCHEMA_NAME,
                "version": SCHEMA_VERSION,
            },
            "case": {"slug": self.slug},
            "entities": entities,
            "relationships": relationships,
            "observations": observations,
            "findings": findings,
            "evidence_links": {
                "entities": entity_evidence,
                "relationships": relationship_evidence,
            },
        }

    def export_json(self) -> str:
        return canonical_json(self.export_graph())

    def summary(self) -> dict[str, Any]:
        """Return deterministic counts and classifications for the case."""

        with self.transaction():
            connection = self._require_open()
            counts = {
                "entities": _table_count(connection, "entities"),
                "relationships": _table_count(connection, "relationships"),
                "observations": _table_count(connection, "observations"),
                "findings": _table_count(connection, "findings"),
                "entity_evidence_links": _table_count(
                    connection,
                    "entity_evidence",
                ),
                "relationship_evidence_links": _table_count(
                    connection,
                    "relationship_evidence",
                ),
                "finding_entity_links": _table_count(
                    connection,
                    "finding_entities",
                ),
                "finding_evidence_links": _table_count(
                    connection,
                    "finding_evidence",
                ),
                "subjects": _table_count(connection, "subjects"),
                "subject_entity_links": _table_count(
                    connection,
                    "subject_entities",
                ),
                "claims": _table_count(connection, "claims"),
                "claim_evidence_links": _table_count(
                    connection,
                    "claim_evidence",
                ),
                "coverage": _table_count(connection, "coverage"),
                "coverage_evidence_links": _table_count(
                    connection,
                    "coverage_evidence",
                ),
            }
            entity_kinds = _group_counts(connection, "entities", "kind")
            predicates = _group_counts(
                connection,
                "relationships",
                "predicate",
            )
            observation_modes = _group_counts(
                connection,
                "observations",
                "mode",
            )
            finding_statuses = _group_counts(
                connection,
                "findings",
                "status",
            )
            finding_severities = _group_counts(
                connection,
                "findings",
                "severity",
            )
            subject_kinds = _group_counts(connection, "subjects", "kind")
            claim_bases = _group_counts(connection, "claims", "basis")
            coverage_statuses = _group_counts(connection, "coverage", "status")
            coverage_capabilities = _group_counts(
                connection,
                "coverage",
                "capability",
            )
        return {
            "schema_version": SCHEMA_VERSION,
            "case_slug": self.slug,
            "counts": counts,
            "entity_kinds": entity_kinds,
            "relationship_predicates": predicates,
            "observation_modes": observation_modes,
            "finding_statuses": finding_statuses,
            "finding_severities": finding_severities,
            "subject_kinds": subject_kinds,
            "claim_bases": claim_bases,
            "coverage_statuses": coverage_statuses,
            "coverage_capabilities": coverage_capabilities,
        }

    def close(self) -> None:
        connection = self._connection
        if connection is None:
            return
        if connection.in_transaction:
            connection.rollback()
        connection.close()
        self._connection = None
        self._transaction_depth = 0

    def __enter__(self) -> "CaseStore":
        self._require_open()
        return self

    def __exit__(
        self,
        exc_type: object,
        exc_value: object,
        traceback: object,
    ) -> None:
        self.close()

    def _prepare_schema(self) -> None:
        """Upgrade a valid v1 database before applying the current contract."""

        connection = self._require_open()
        try:
            metadata = self.schema_metadata
            user_version = int(connection.execute("PRAGMA user_version").fetchone()[0])
        except (sqlite3.DatabaseError, TypeError, ValueError) as error:
            raise CaseIntegrityError("invalid case schema metadata") from error
        if user_version == DATABASE_SCHEMA_VERSION:
            return
        legacy_metadata = {
            "case_slug": self.slug,
            "schema_name": SCHEMA_NAME,
            "schema_version": SCHEMA_VERSION,
        }
        if (
            user_version != _LEGACY_DATABASE_SCHEMA_VERSION
            or metadata != legacy_metadata
        ):
            raise CaseIntegrityError(
                "case database is neither the current schema nor a valid v1 schema"
            )
        self._migrate_v1_to_v2()

    def _migrate_v1_to_v2(self) -> None:
        """Add stable knowledge tables while preserving the complete v1 graph."""

        connection = self._require_open()
        try:
            with self.transaction():
                metadata = self.schema_metadata
                expected = {
                    "case_slug": self.slug,
                    "schema_name": SCHEMA_NAME,
                    "schema_version": SCHEMA_VERSION,
                }
                user_version = int(
                    connection.execute("PRAGMA user_version").fetchone()[0]
                )
                if (
                    metadata != expected
                    or user_version != _LEGACY_DATABASE_SCHEMA_VERSION
                ):
                    raise CaseIntegrityError(
                        "v1 migration precondition changed during upgrade"
                    )
                foreign_key_failures = tuple(
                    connection.execute("PRAGMA foreign_key_check")
                )
                if foreign_key_failures:
                    raise CaseIntegrityError(
                        "v1 case contains invalid foreign-key references"
                    )

                entities = tuple(
                    self._entity_record(row)
                    for row in connection.execute("SELECT * FROM entities ORDER BY id")
                )
                tuple(
                    self._observation_record(row)
                    for row in connection.execute(
                        "SELECT * FROM observations ORDER BY id"
                    )
                )
                tuple(
                    self._relationship_record(row)
                    for row in connection.execute(
                        "SELECT * FROM relationships ORDER BY id"
                    )
                )
                for row in connection.execute("SELECT id FROM findings ORDER BY id"):
                    finding_id = str(row["id"])
                    if self.get_finding(finding_id) is None:
                        raise CaseIntegrityError(
                            f"finding disappeared during migration: {finding_id}"
                        )

                for statement in _KNOWLEDGE_SCHEMA_STATEMENTS:
                    connection.execute(statement)

                for record in entities:
                    entity = Entity(
                        kind=str(record["kind"]),
                        key=str(record["key"]),
                        label=str(record["label"]),
                        properties=record["properties"],
                    )
                    subject = Subject(entity.kind, entity.key)
                    self.add_subject(subject)
                    self._link_subject_entity(subject.id, entity.id)

                entity_evidence = tuple(
                    connection.execute(
                        """
                        SELECT entity_id, observation_id
                        FROM entity_evidence
                        ORDER BY entity_id, observation_id
                        """
                    )
                )
                for row in entity_evidence:
                    self._materialise_entity_snapshot_claims(
                        str(row["entity_id"]),
                        str(row["observation_id"]),
                    )
                relationship_evidence = tuple(
                    connection.execute(
                        """
                        SELECT relationship_id, observation_id
                        FROM relationship_evidence
                        ORDER BY relationship_id, observation_id
                        """
                    )
                )
                for row in relationship_evidence:
                    self._materialise_relationship_claim(
                        str(row["relationship_id"]),
                        str(row["observation_id"]),
                    )

                connection.execute(
                    """
                    INSERT INTO schema_metadata (key, value_json)
                    VALUES ('database_schema_version', ?)
                    """,
                    (canonical_json(DATABASE_SCHEMA_VERSION),),
                )
                connection.execute(f"PRAGMA user_version = {DATABASE_SCHEMA_VERSION}")
        except CaseIntegrityError:
            raise
        except (sqlite3.DatabaseError, TypeError, ValueError) as error:
            raise CaseIntegrityError("v1 case migration failed") from error

    def _initialise_schema(self) -> None:
        connection = self._require_open()
        connection.execute("BEGIN IMMEDIATE")
        try:
            for statement in (*_SCHEMA_STATEMENTS, *_KNOWLEDGE_SCHEMA_STATEMENTS):
                connection.execute(statement)
            metadata = {
                "schema_name": SCHEMA_NAME,
                "schema_version": SCHEMA_VERSION,
                "database_schema_version": DATABASE_SCHEMA_VERSION,
                "case_slug": self.slug,
            }
            connection.executemany(
                """
                INSERT INTO schema_metadata (key, value_json)
                VALUES (?, ?)
                """,
                (
                    (key, canonical_json(value))
                    for key, value in sorted(metadata.items())
                ),
            )
            connection.execute(f"PRAGMA user_version = {DATABASE_SCHEMA_VERSION}")
            connection.commit()
        except BaseException:
            connection.rollback()
            raise

    def _validate_schema(self) -> None:
        connection = self._require_open()
        try:
            metadata = self.schema_metadata
        except (sqlite3.DatabaseError, ValueError) as error:
            raise CaseIntegrityError("invalid case schema metadata") from error
        expected = {
            "case_slug": self.slug,
            "schema_name": SCHEMA_NAME,
            "schema_version": SCHEMA_VERSION,
            "database_schema_version": DATABASE_SCHEMA_VERSION,
        }
        if metadata != expected:
            raise CaseIntegrityError(
                f"case schema metadata mismatch: expected {expected!r}, "
                f"found {metadata!r}"
            )
        user_version = int(connection.execute("PRAGMA user_version").fetchone()[0])
        if user_version != DATABASE_SCHEMA_VERSION:
            raise CaseIntegrityError(
                f"unsupported case database schema version: {user_version}"
            )
        foreign_keys = int(connection.execute("PRAGMA foreign_keys").fetchone()[0])
        synchronous = int(connection.execute("PRAGMA synchronous").fetchone()[0])
        if foreign_keys != 1:
            raise CaseIntegrityError("SQLite foreign keys are not enabled")
        if synchronous != 2:
            raise CaseIntegrityError("SQLite synchronous mode is not FULL")

    def _link_evidence(
        self,
        table: str,
        record_column: str,
        record_id: str,
        observation_id: str,
    ) -> None:
        if table not in {"entity_evidence", "relationship_evidence"}:
            raise AssertionError("untrusted evidence table")
        if record_column not in {"entity_id", "relationship_id"}:
            raise AssertionError("untrusted evidence column")
        try:
            with self.transaction():
                self._require_open().execute(
                    f"""
                    INSERT OR IGNORE INTO {table} (
                        {record_column},
                        observation_id
                    )
                    VALUES (?, ?)
                    """,
                    (record_id, observation_id),
                )
        except sqlite3.IntegrityError as error:
            raise CaseReferenceError(
                "evidence links require existing graph records and observations"
            ) from error

    def _link_subject_entity(self, subject_id: str, entity_id: str) -> None:
        connection = self._require_open()
        existing = connection.execute(
            """
            SELECT subject_id, entity_id
            FROM subject_entities
            WHERE entity_id = ?
            """,
            (entity_id,),
        ).fetchone()
        if existing is not None:
            if (
                str(existing["subject_id"]) != subject_id
                or str(existing["entity_id"]) != entity_id
            ):
                raise CaseIntegrityError(
                    "legacy entity is already mapped to a different subject"
                )
            return
        try:
            connection.execute(
                """
                INSERT INTO subject_entities (subject_id, entity_id)
                VALUES (?, ?)
                """,
                (subject_id, entity_id),
            )
        except sqlite3.IntegrityError as error:
            raise CaseReferenceError(
                "subject aliases require existing subjects and entities"
            ) from error

    def _materialise_entity_snapshot_claims(
        self,
        entity_id: str,
        observation_id: str,
    ) -> None:
        entity = self.get_entity(entity_id)
        observation = self.get_observation(observation_id)
        subject = self.subject_for_entity(entity_id)
        if entity is None or observation is None or subject is None:
            raise CaseIntegrityError(
                "entity snapshot claim requires a mapped entity and observation"
            )
        basis = _claim_basis_for_observation(observation)
        self.add_claim(
            Claim(
                subject_id=subject.id,
                predicate=_LABEL_CLAIM_PREDICATE,
                value=entity.label,
                observed_at=observation.retrieved_at,
                evidence_ids=(observation.id,),
                basis=basis,  # type: ignore[arg-type]
                source_entity_id=entity.id,
                qualifiers={},
            )
        )
        properties = entity.to_dict()["properties"]
        for name in sorted(properties):
            self.add_claim(
                Claim(
                    subject_id=subject.id,
                    predicate=_PROPERTY_CLAIM_PREDICATE,
                    value=properties[name],
                    observed_at=observation.retrieved_at,
                    evidence_ids=(observation.id,),
                    basis=basis,  # type: ignore[arg-type]
                    source_entity_id=entity.id,
                    qualifiers={"name": name},
                )
            )

    def _materialise_relationship_claim(
        self,
        relationship_id: str,
        observation_id: str,
    ) -> None:
        relationship = self.get_relationship(relationship_id)
        observation = self.get_observation(observation_id)
        if relationship is None or observation is None:
            raise CaseIntegrityError(
                "relationship claim requires a relationship and observation"
            )
        source = self.subject_for_entity(relationship.source_id)
        target = self.subject_for_entity(relationship.target_id)
        if source is None or target is None:
            raise CaseIntegrityError(
                "relationship claim endpoints must map to stable subjects"
            )
        properties = relationship.to_dict()["properties"]
        self.add_claim(
            Claim(
                subject_id=source.id,
                predicate=f"{_RELATIONSHIP_CLAIM_PREFIX}{relationship.predicate}",
                value={
                    "target_subject_id": target.id,
                    "target_kind": target.kind,
                    "target_key": target.key,
                },
                observed_at=observation.retrieved_at,
                evidence_ids=(observation.id,),
                basis=_claim_basis_for_observation(observation),  # type: ignore[arg-type]
                source_entity_id=relationship.source_id,
                qualifiers={
                    "relationship_id": relationship.id,
                    "properties": _bounded_relationship_properties(properties),
                },
            )
        )

    def _entity_record(self, row: sqlite3.Row) -> dict[str, Any]:
        entity = Entity(
            kind=str(row["kind"]),
            key=str(row["key"]),
            label=str(row["label"]),
            properties=_properties_from_json(row["properties_json"]),
        )
        _verify_stored_id(entity.id, str(row["id"]), "entity")
        return entity.to_dict()

    def _observation_record(self, row: sqlite3.Row) -> dict[str, Any]:
        observation = Observation(
            collector=str(row["collector"]),
            version=str(row["collector_version"]),
            mode=str(row["mode"]),  # type: ignore[arg-type]
            source_uri=str(row["source_uri"]),
            retrieved_at=str(row["retrieved_at"]),
            raw_sha256=str(row["raw_sha256"]),
            properties=_properties_from_json(row["properties_json"]),
        )
        _verify_stored_id(
            observation.id,
            str(row["id"]),
            "observation",
        )
        return observation.to_dict()

    def _relationship_record(self, row: sqlite3.Row) -> dict[str, Any]:
        relationship = Relationship(
            source_id=str(row["source_id"]),
            predicate=str(row["predicate"]),
            target_id=str(row["target_id"]),
            properties=_properties_from_json(row["properties_json"]),
        )
        _verify_stored_id(
            relationship.id,
            str(row["id"]),
            "relationship",
        )
        return relationship.to_dict()

    def _require_open(self) -> sqlite3.Connection:
        if self._connection is None:
            raise RuntimeError("case store is closed")
        return self._connection


def _cases_root(workspace: Path | str, *, create: bool) -> Path:
    workspace_path = Path(workspace).expanduser()
    if not workspace_path.is_absolute():
        workspace_path = Path.cwd() / workspace_path
    cases_root = workspace_path / "cases"
    if create:
        cases_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    _verify_private_directory(cases_root, "cases directory")
    return cases_root


def _verify_private_directory(path: Path, description: str) -> None:
    try:
        status = path.lstat()
    except FileNotFoundError as error:
        raise FileNotFoundError(f"{description} does not exist: {path}") from error
    if stat.S_ISLNK(status.st_mode):
        raise ValueError(f"{description} cannot be a symlink: {path}")
    if not stat.S_ISDIR(status.st_mode):
        raise ValueError(f"{description} must be a real directory: {path}")
    path.chmod(0o700, follow_symlinks=False)


def _create_private_file(path: Path) -> int:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    flags |= getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    return os.open(path, flags, 0o600)


def _verify_regular_file(path: Path, description: str) -> None:
    try:
        status = path.lstat()
    except FileNotFoundError as error:
        raise FileNotFoundError(f"{description} does not exist: {path}") from error
    if stat.S_ISLNK(status.st_mode):
        raise ValueError(f"{description} cannot be a symlink: {path}")
    if not stat.S_ISREG(status.st_mode):
        raise ValueError(f"{description} must be a regular file: {path}")


def _connect(path: Path) -> sqlite3.Connection:
    connection = sqlite3.connect(
        path,
        timeout=10.0,
        isolation_level=None,
    )
    connection.row_factory = sqlite3.Row
    try:
        connection.execute("PRAGMA busy_timeout = 10000")
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA synchronous = FULL")
        connection.execute("PRAGMA journal_mode = DELETE")
        connection.execute("PRAGMA temp_store = MEMORY")
    except BaseException:
        connection.close()
        raise
    return connection


def _properties_from_json(value: Any) -> dict[str, Any]:
    return _object_from_json(value, "stored properties")


def _object_from_json(value: Any, description: str) -> dict[str, Any]:
    decoded = _json_from_text(value, description)
    if not isinstance(decoded, dict):
        raise CaseIntegrityError(f"{description} must be a JSON object")
    return decoded


def _json_from_text(value: Any, description: str) -> Any:
    if not isinstance(value, str):
        raise CaseIntegrityError(f"{description} is not JSON text")
    try:
        return strict_json_loads(value)
    except (TypeError, ValueError) as error:
        raise CaseIntegrityError(f"{description} contains invalid JSON") from error


def _verify_subject_row(subject: Subject, row: sqlite3.Row) -> None:
    stored = Subject(kind=str(row["kind"]), key=str(row["key"]))
    if stored != subject or str(row["id"]) != subject.id:
        raise CaseIntegrityError(
            "subject identifier collides with different stored content"
        )


def _claim_basis_for_observation(observation: Observation) -> str:
    if observation.mode == "derived":
        return "derived"
    if observation.mode == "supplied":
        return "asserted"
    return "observed"


def _bounded_relationship_properties(properties: Any) -> dict[str, Any]:
    if not isinstance(properties, dict):
        raise CaseIntegrityError("relationship properties must be a JSON object")
    rendered = canonical_json(properties)
    size = len(rendered.encode("utf-8"))
    if size <= _MAX_RELATIONSHIP_CLAIM_PROPERTIES_BYTES:
        return properties
    return {
        "omitted": True,
        "canonical_bytes": size,
        "sha256": stable_digest(properties),
    }


def _verify_stored_id(computed: str, stored: str, record_type: str) -> None:
    if computed != stored:
        raise CaseIntegrityError(
            f"stored {record_type} content does not match its identifier"
        )


def _table_count(connection: sqlite3.Connection, table: str) -> int:
    allowed = {
        "entities",
        "relationships",
        "observations",
        "findings",
        "entity_evidence",
        "relationship_evidence",
        "finding_entities",
        "finding_evidence",
        "subjects",
        "subject_entities",
        "claims",
        "claim_evidence",
        "coverage",
        "coverage_evidence",
    }
    if table not in allowed:
        raise AssertionError("untrusted table name")
    return int(connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])


def _group_counts(
    connection: sqlite3.Connection,
    table: str,
    column: str,
) -> dict[str, int]:
    allowed = {
        ("entities", "kind"),
        ("relationships", "predicate"),
        ("observations", "mode"),
        ("findings", "status"),
        ("findings", "severity"),
        ("subjects", "kind"),
        ("claims", "basis"),
        ("coverage", "status"),
        ("coverage", "capability"),
    }
    if (table, column) not in allowed:
        raise AssertionError("untrusted group query")
    rows = connection.execute(
        f"""
        SELECT {column} AS value, COUNT(*) AS count
        FROM {table}
        GROUP BY {column}
        ORDER BY {column}
        """
    )
    return {str(row["value"]): int(row["count"]) for row in rows}

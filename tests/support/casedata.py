"""Build invented case data in memory, for correlation and report tests."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from nos_eye.correlate import CaseData
from nos_eye.models import Confidence, Entity, EntityType, Finding, Relation
from nos_eye.normalize import normalize

NOW = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)


@dataclass
class CaseBuilder:
    entities: dict[tuple[EntityType, str], Entity] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    relations: list[Relation] = field(default_factory=list)

    def entity(self, type_: EntityType, value: str) -> Entity:
        key = (type_, normalize(type_, value))
        if key not in self.entities:
            self.entities[key] = Entity(
                id=len(self.entities) + 1,
                case_id=1,
                type=type_,
                value=value,
                normalized=key[1],
                first_seen=NOW,
                last_seen=NOW,
            )
        return self.entities[key]

    def finding(
        self,
        subject: Entity,
        kind: str,
        data: dict[str, Any] | None = None,
        *,
        source: str = "test",
        confidence: Confidence = Confidence.CONFIRMED,
        evidence_url: str | None = None,
    ) -> Finding:
        finding = Finding(
            id=len(self.findings) + 1,
            case_id=1,
            entity_id=subject.id,
            run_id=1,
            source=source,
            kind=kind,
            data=data or {},
            evidence_url=evidence_url,
            fetched_at=NOW,
            confidence=confidence,
            confidence_reason="Invented for a test",
            expires_at=None,
        )
        self.findings.append(finding)
        return finding

    def relate(self, src: Entity, dst: Entity, type_: str, finding: Finding) -> Relation:
        relation = Relation(
            id=len(self.relations) + 1,
            case_id=1,
            src_id=src.id,
            dst_id=dst.id,
            type=type_,
            finding_id=finding.id,
        )
        self.relations.append(relation)
        return relation

    def resolves(self, host: str, ip: str, type_: EntityType = EntityType.HOST) -> Entity:
        source = self.entity(type_, host)
        address = self.entity(EntityType.IP, ip)
        finding = self.finding(source, "dns_a", {"address": ip}, source="dns")
        self.relate(source, address, "resolves_to", finding)
        return address

    def name_server(self, domain: str, server: str) -> None:
        source = self.entity(EntityType.DOMAIN, domain)
        target = self.entity(EntityType.HOST, server)
        finding = self.finding(source, "dns_ns", {"name_server": server}, source="dns")
        self.relate(source, target, "name_server", finding)

    def certificate(self, domain: str, names: list[str], not_after: datetime) -> Finding:
        subject = self.entity(EntityType.DOMAIN, domain)
        valid = not_after > NOW
        finding = self.finding(
            subject,
            "certificate",
            {"names": names, "not_after": not_after.isoformat()},
            source="crtsh",
            confidence=Confidence.LIKELY if valid else Confidence.WEAK,
            evidence_url=f"https://crt.sh/?id={len(self.findings) + 1}",
        )
        for name in names:
            base = name.removeprefix("*.")
            if base != subject.normalized:
                self.relate(
                    subject, self.entity(EntityType.HOST, base), "named_in_certificate", finding
                )
        return finding

    def data(self) -> CaseData:
        return CaseData(
            entities=list(self.entities.values()),
            findings=self.findings,
            relations=self.relations,
            now=NOW,
        )

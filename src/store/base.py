from abc import ABC, abstractmethod
from typing import Dict, List, Optional, Set, Tuple

SITE_DAYS = 90


class StoreError(Exception):
    pass


class Store(ABC):

    @abstractmethod
    def get_cve(self, cve_id: str) -> Optional[Dict]:
        raise NotImplementedError

    @abstractmethod
    def get_cves(self, cve_ids) -> Tuple[Dict[str, Dict], Set[str]]:
        raise NotImplementedError

    @abstractmethod
    def upsert_cve(self, data: Dict) -> bool:
        raise NotImplementedError

    @abstractmethod
    def bulk_save_states(self, updates: List[Dict], label: str = "상태") -> int:
        raise NotImplementedError

    @abstractmethod
    def patch_states(self, updates: List[Dict], label: str = "상태") -> int:
        raise NotImplementedError

    @abstractmethod
    def count_tracked(self) -> int:
        raise NotImplementedError

    @abstractmethod
    def get_tracked_ids(self) -> List[str]:
        raise NotImplementedError

    @abstractmethod
    def get_rows_missing_vendor(self) -> List[Dict]:
        raise NotImplementedError

    @abstractmethod
    def get_rows_needing_cvss(self) -> List[Dict]:
        raise NotImplementedError

    @abstractmethod
    def get_translation_backfill_candidates(self, limit: int, after: str, rule: int) -> List[Dict]:
        raise NotImplementedError

    @abstractmethod
    def get_translation_priority_candidates(self, limit: int, since: str, rule: int) -> List[Dict]:
        raise NotImplementedError

    @abstractmethod
    def get_title_regen_candidates(self, limit: int, rule: int) -> List[Dict]:
        raise NotImplementedError

    @abstractmethod
    def get_missing_report_candidates(self, limit: int = 20) -> List[Dict]:
        raise NotImplementedError

    @abstractmethod
    def count_missing_reports(self) -> Dict[str, int]:
        raise NotImplementedError

    @abstractmethod
    def get_analysis_refresh_candidates(self, limit: int, rule: int, days: int = SITE_DAYS) -> List[Dict]:
        raise NotImplementedError

    @abstractmethod
    def count_analysis_refresh(self, rule: int, cap: int = 1000, days: int = SITE_DAYS) -> Dict[str, int]:
        raise NotImplementedError

    @abstractmethod
    def get_rule_recheck_candidates(self, limit: int = 10) -> List[Dict]:
        raise NotImplementedError

    @abstractmethod
    def get_rule_rows(self, cve_ids, days: int = 90) -> Dict[str, Dict]:
        raise NotImplementedError

    @abstractmethod
    def get_pipeline_state(self) -> Dict:
        raise NotImplementedError

    @abstractmethod
    def set_pipeline_state(self, state: Dict) -> bool:
        raise NotImplementedError

    @abstractmethod
    def request_full_export(self) -> bool:
        raise NotImplementedError

    @abstractmethod
    def get_snapshot_digest(self, source: str) -> Optional[str]:
        raise NotImplementedError

    @abstractmethod
    def get_snapshot_ids(self, source: str) -> Set[str]:
        raise NotImplementedError

    @abstractmethod
    def save_snapshot(self, source: str, digest: str, ids) -> bool:
        raise NotImplementedError

    @abstractmethod
    def take_full_export_flag(self) -> bool:
        raise NotImplementedError

    @abstractmethod
    def has_full_export_flag(self) -> bool:
        raise NotImplementedError

    @abstractmethod
    def clear_full_export_flag(self) -> None:
        raise NotImplementedError

    @abstractmethod
    def export_rows(self, since: Optional[str], days: int = SITE_DAYS) -> List[Dict]:
        raise NotImplementedError

    @abstractmethod
    def live_ids(self, days: int = SITE_DAYS) -> Set[str]:
        raise NotImplementedError

    @abstractmethod
    def count_rows(self, tracked: bool = False) -> int:
        raise NotImplementedError

    @abstractmethod
    def row_counts(self) -> Dict[str, int]:
        raise NotImplementedError

    @abstractmethod
    def retention_rows(self, before: str, limit: int, *, tracked: bool = False,
                       unalerted: bool = False, oldest_first: bool = False,
                       offset: int = 0) -> List[Dict]:
        raise NotImplementedError

    @abstractmethod
    def delete_markers(self, before: str, limit: int) -> int:
        raise NotImplementedError

    @abstractmethod
    def blank_states(self, ids) -> int:
        raise NotImplementedError

    @abstractmethod
    def delete_rows(self, ids) -> int:
        raise NotImplementedError
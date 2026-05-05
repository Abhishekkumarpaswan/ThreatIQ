"""
MordorDataLoader: Load and process Mordor Security Dataset events
Converts real Windows security events to ML-ready feature vectors
"""

import json
import logging
from pathlib import Path
from typing import List, Dict, Tuple, Optional
import numpy as np
from datetime import datetime
import re
import tarfile

logger = logging.getLogger(__name__)


class MordorDataLoader:
    """Load and process Mordor Security Dataset events for ML training"""
    
    # Map MITRE tactics to threat labels (1=threat, 0=normal)
    THREAT_TACTICS = {
        'credential_access': 1,
        'defense_evasion': 1,
        'discovery': 1,
        'execution': 1,
        'lateral_movement': 1,
        'persistence': 1,
        'privilege_escalation': 1,
        'impact': 1,
        'command_and_control': 1,
        'collection': 1,
        'exfiltration': 1,
        'reconnaissance': 1,
    }
    
    # Map Sysmon Event IDs to threat indicators
    SYSMON_EVENT_RISK = {
        1: 0.2,   # Process Create - low risk baseline
        3: 0.3,   # Network Connection - check destination
        6: 0.7,   # Driver Load - high risk (malware)
        7: 0.8,   # Image Loaded - DLL injection indicators
        8: 0.9,   # CreateRemoteThread - high risk
        9: 0.3,   # RawAccessRead - low to medium
        10: 0.85, # ProcessAccess - suspicious access patterns
        11: 0.2,  # FileCreate - benign by default
        12: 0.6,  # RegistryObjectAddOrDelete - persistence indicator
        13: 0.5,  # RegistrySetValue - configuration change
        14: 0.5,  # RegistryObjectRename - suspicious activity
        15: 0.3,  # FileCreateStreamHash - alternate data stream
        17: 0.4,  # PipeEvent - inter-process communication
        18: 0.6,  # PipeConnected - suspicious IPC
        19: 0.7,  # WmiEvent - WMI abuse
        20: 0.7,  # WmiEvent - WMI abuse
        21: 0.7,  # WmiEvent - WMI abuse
        22: 0.4,  # DNSQuery - check destination
        23: 0.3,  # FileDelete - benign or evidence removal
        26: 0.8,  # ClipboardChange - data exfiltration
        27: 0.4,  # ProcessTampering - code injection attempt
        28: 0.9,  # HWBreakpoint - kernel code injection
    }
    
    # Windows security events
    SECURITY_EVENT_RISK = {
        4624: 0.1,  # Successful logon
        4625: 0.7,  # Failed logon - brute force indicator
        4720: 0.2,  # User account created
        4722: 0.3,  # User account enabled
        4728: 0.6,  # User added to local group - privilege escalation
        4732: 0.7,  # User added to privileged group
        4769: 0.8,  # Kerberos TGS ticket requested - unusual
        4771: 0.7,  # Kerberos pre-authentication failed
        4776: 0.6,  # NTLM authentication
        5156: 0.3,  # Network connection allowed
        5158: 0.5,  # Network bind attempt
    }
    
    def __init__(self):
        self.events_cache = {}
        self.feature_stats = {
            'total_events': 0,
            'threat_events': 0,
            'normal_events': 0,
            'failed_logins': 0,
            'unique_users': set(),
            'unique_hosts': set(),
        }
    
    def _reset_feature_stats(self):
        """Reset per-run statistics before building a dataset."""
        self.feature_stats = {
            'total_events': 0,
            'threat_events': 0,
            'normal_events': 0,
            'failed_logins': 0,
            'unique_users': set(),
            'unique_hosts': set(),
        }
    
    def load_jsonl_file(self, file_path: str) -> List[Dict]:
        """Load JSONL format security events"""
        events = []
        try:
            with open(file_path, 'r') as f:
                for line_num, line in enumerate(f, 1):
                    try:
                        event = json.loads(line.strip())
                        events.append(event)
                    except json.JSONDecodeError as e:
                        logger.warning(f"Failed to parse line {line_num}: {e}")
                        continue
            logger.info(f"✓ Loaded {len(events)} events from {file_path}")
            return events
        except Exception as e:
            logger.error(f"Failed to load JSONL file: {e}")
            return []
    
    def load_jsonl_from_archive(self, archive_path: str) -> List[Dict]:
        """Load JSONL security events directly from a .tar.gz archive."""
        events = []
        try:
            with tarfile.open(archive_path, 'r:gz') as archive:
                members = [member for member in archive.getmembers() if member.name.endswith('.json')]
                if not members:
                    logger.warning(f"No JSON files found inside archive: {archive_path}")
                    return []
                
                for member in members:
                    extracted = archive.extractfile(member)
                    if extracted is None:
                        continue
                    
                    for line_num, raw_line in enumerate(extracted, 1):
                        try:
                            line = raw_line.decode('utf-8').strip()
                            if not line:
                                continue
                            event = json.loads(line)
                            events.append(event)
                        except json.JSONDecodeError as e:
                            logger.warning(
                                "Failed to parse archived line %s in %s (%s): %s",
                                line_num,
                                archive_path,
                                member.name,
                                e,
                            )
                            continue
            
            logger.info(f"✓ Loaded {len(events)} events from archive {archive_path}")
            return events
        except Exception as e:
            logger.error(f"Failed to load archive {archive_path}: {e}")
            return []
    
    def load_mordor_dataset(self, dataset_path: str, tactic: Optional[str] = None) -> List[Dict]:
        """Load events from Mordor dataset directory"""
        dataset_path = Path(dataset_path)
        all_events = []
        
        if tactic:
            # Load specific tactic folder
            tactic_path = dataset_path / tactic
            if not tactic_path.exists():
                logger.warning(f"Tactic path does not exist: {tactic_path}")
            else:
                json_files = list(tactic_path.rglob('*.json'))
                for json_file in json_files:
                    events = self.load_jsonl_file(str(json_file))
                    all_events.extend(events)
                
                tar_files = list(tactic_path.rglob('*.tar.gz'))
                if not json_files and tar_files:
                    logger.info(
                        "No loose JSON files found for tactic '%s'. Loading %s archive files.",
                        tactic,
                        len(tar_files),
                    )
                for tar_file in tar_files:
                    events = self.load_jsonl_from_archive(str(tar_file))
                    all_events.extend(events)
        else:
            # Load all tactics
            json_files = list(dataset_path.rglob('*.json'))
            for json_file in json_files:
                events = self.load_jsonl_file(str(json_file))
                all_events.extend(events)
            tar_files = list(dataset_path.rglob('*.tar.gz'))
            for tar_file in tar_files:
                events = self.load_jsonl_from_archive(str(tar_file))
                all_events.extend(events)
        
        logger.info(f"✓ Total events loaded: {len(all_events)}")
        return all_events
    
    def extract_features(self, event: Dict) -> np.ndarray:
        """
        Extract ML features from security event
        Returns 10-dimensional feature vector matching ml_model.py requirements:
        [failed_attempts, data_transferred_mb, geographical_anomaly, new_device,
         is_new_user, user_history_violations, hour, malware_detected, 
         interaction_feature, connection_attempts]
        """
        
        features = [
            self._extract_failed_attempts(event),      # 0: failed_attempts
            self._extract_data_transferred(event),     # 1: data_transferred_mb
            self._extract_geographical_anomaly(event), # 2: geographical_anomaly
            self._extract_new_device(event),           # 3: new_device
            self._extract_is_new_user(event),          # 4: is_new_user
            self._extract_user_violations(event),      # 5: user_history_violations
            self._extract_hour(event),                 # 6: hour
            self._extract_malware_detected(event),     # 7: malware_detected
            self._extract_interaction_feature(event),  # 8: interaction_feature
            self._extract_connection_attempts(event),  # 9: connection_attempts
        ]
        
        return np.array(features, dtype=np.float32)
    
    def _extract_failed_attempts(self, event: Dict) -> float:
        """Extract failed login attempts indicator (0-10 scale)"""
        event_id = event.get('event_id', 0)
        
        # Security event 4625 = failed logon
        if event_id == 4625:
            return 1.0  # Each failed logon = 1 attempt
        
        # Sysmon events don't track failed attempts directly
        return 0.0
    
    def _extract_data_transferred(self, event: Dict) -> float:
        """Extract data transfer volume (0-100 MB scale)"""
        event_data = event.get('event_data', {})
        
        # Look for network data transfer
        if 'SourcePort' in event_data and 'DestinationPort' in event_data:
            # Network connection detected - estimate based on event size
            message = event.get('message', '')
            if 'large' in message.lower() or 'transfer' in message.lower():
                return 50.0
            return 5.0
        
        return 0.0
    
    def _extract_geographical_anomaly(self, event: Dict) -> float:
        """Extract geographical anomaly indicator (0-1 scale)"""
        event_data = event.get('event_data', {})
        
        # Check for non-local IPs
        destination_ip = event_data.get('DestinationIp', '')
        source_ip = event_data.get('SourceIp', '')
        
        # Common internal ranges
        internal_ranges = ['192.168', '10.', '172.16', '127.', 'localhost']
        
        is_internal = any(ip.startswith(r) for r in internal_ranges 
                         for ip in [destination_ip, source_ip] if ip)
        
        return 0.2 if is_internal else 0.7  # External IPs are anomalous
    
    def _extract_new_device(self, event: Dict) -> float:
        """Extract new device indicator (0-1 scale)"""
        # In Mordor data, devices are typically consistent within simulation
        # This is a placeholder for runtime data
        return 0.3
    
    def _extract_is_new_user(self, event: Dict) -> float:
        """Extract new user indicator (0-1 scale)"""
        user_field = event.get('user', '')
        
        # Handle dict user object (extract username)
        if isinstance(user_field, dict):
            user = user_field.get('name', user_field.get('identifier', str(user_field)))
        else:
            user = str(user_field)
        
        if user and user not in self.feature_stats['unique_users']:
            self.feature_stats['unique_users'].add(user)
            return 1.0
        
        return 0.0
    
    def _extract_user_violations(self, event: Dict) -> float:
        """Extract user history violations (0-10 scale)"""
        user = event.get('user', '')
        event_id = event.get('event_id', 0)
        
        # Privilege escalation events are violations
        if event_id in [4728, 4732, 4756]:  # Group membership changes
            return 3.0
        
        # Failed logins are violations
        if event_id == 4625:
            self.feature_stats['failed_logins'] += 1
            return min(10.0, self.feature_stats['failed_logins'] / 10.0)
        
        return 0.0
    
    def _extract_hour(self, event: Dict) -> float:
        """Extract hour of day (0-23 scale)"""
        timestamp = event.get('@timestamp', '')
        
        try:
            dt = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
            return float(dt.hour)
        except:
            return 12.0  # Default to noon
    
    def _extract_malware_detected(self, event: Dict) -> float:
        """Extract malware detection indicator (0-1 scale)"""
        event_id = event.get('event_id', 0)
        message = event.get('message', '').lower()
        
        # Sysmon events indicating potential malware
        malware_events = {
            6: 0.9,   # Driver Load
            8: 0.85,  # CreateRemoteThread
            10: 0.8,  # ProcessAccess (suspicious)
            28: 0.9,  # HWBreakpoint
        }
        
        if event_id in malware_events:
            return malware_events[event_id]
        
        # Check for suspicious keywords
        suspicious_keywords = ['malware', 'rootkit', 'trojan', 'ransomware', 'worm', 'backdoor']
        if any(keyword in message for keyword in suspicious_keywords):
            return 0.9
        
        return 0.0
    
    def _extract_interaction_feature(self, event: Dict) -> float:
        """Extract user interaction feature (0-1 scale)"""
        event_id = event.get('event_id', 0)
        
        # User interaction events
        if event_id in [4624, 4720, 4722]:  # Logon, user creation/enabled
            return 0.5
        
        # System events (non-interactive)
        return 0.0
    
    def _extract_connection_attempts(self, event: Dict) -> float:
        """Extract connection attempts (0-10 scale)"""
        event_id = event.get('event_id', 0)
        event_data = event.get('event_data', {})
        
        # Network connections
        if event_id == 3:  # Sysmon: Network Connection
            return 1.0
        
        # Kerberos authentication attempts
        if event_id in [4769, 4771, 4776]:
            return 0.5
        
        return 0.0
    
    def label_event(self, event: Dict, tactic: str = 'discovery') -> int:
        """
        Label event as threat (1) or normal (0)
        
        Args:
            event: Security event dictionary
            tactic: MITRE ATT&CK tactic name
            
        Returns:
            1 if threat/malicious, 0 if normal
        """
        # Mordor datasets are curated attack datasets - label as threat
        return 1
    
    def create_training_dataset(self, 
                               dataset_path: str, 
                               tactic: Optional[str] = 'discovery',
                               max_samples: Optional[int] = None) -> Tuple[np.ndarray, np.ndarray]:
        """
        Create training dataset from Mordor events
        
        Returns:
            X_train: Feature matrix (N, 10)
            y_train: Labels (N,) - 0=normal, 1=threat
        """
        logger.info(f"Loading Mordor dataset from {dataset_path}...")
        self._reset_feature_stats()
        
        events = self.load_mordor_dataset(dataset_path, tactic)
        
        if max_samples:
            events = events[:max_samples]
        
        logger.info(f"Processing {len(events)} events...")
        
        X_train = []
        y_train = []
        
        for i, event in enumerate(events):
            try:
                features = self.extract_features(event)
                label = self.label_event(event, tactic)
                
                X_train.append(features)
                y_train.append(label)
                
                if (i + 1) % 500 == 0:
                    logger.info(f"  Processed {i + 1} events...")
                
            except Exception as e:
                logger.warning(f"Failed to process event {i}: {e}")
                continue
        
        if X_train:
            X_train = np.array(X_train, dtype=np.float32).reshape(-1, 10)
        else:
            X_train = np.empty((0, 10), dtype=np.float32)
        
        y_train = np.array(y_train, dtype=np.int32)
        
        # Update statistics
        self.feature_stats['total_events'] = len(X_train)
        self.feature_stats['threat_events'] = np.sum(y_train)
        self.feature_stats['normal_events'] = len(X_train) - self.feature_stats['threat_events']
        
        logger.info(f"✓ Created training dataset:")
        logger.info(f"  - Samples: {len(X_train)}")
        logger.info(f"  - Features: {X_train.shape[1]}")
        logger.info(f"  - Threat events: {self.feature_stats['threat_events']}")
        logger.info(f"  - Normal events: {self.feature_stats['normal_events']}")
        logger.info(f"  - Unique users: {len(self.feature_stats['unique_users'])}")
        logger.info(f"  - Unique hosts: {len(self.feature_stats['unique_hosts'])}")
        
        return X_train, y_train
    
    def create_balanced_dataset(self, 
                               dataset_path: str,
                               tactic: str = 'discovery') -> Tuple[np.ndarray, np.ndarray]:
        """
        Create balanced dataset with synthetic normal events for better training
        
        Since Mordor datasets only contain attack data, we add synthetic normal events
        """
        X_threat, y_threat = self.create_training_dataset(dataset_path, tactic)
        
        if len(X_threat) == 0:
            logger.warning(f"No threat samples available for tactic '{tactic}'")
            return np.empty((0, 10), dtype=np.float32), np.empty((0,), dtype=np.int32)
        
        # Generate synthetic normal events (20% of threat events)
        n_normal = max(len(X_threat) // 5, 10)
        X_normal = np.random.randn(n_normal, 10) * 0.3 + 0.1
        y_normal = np.zeros(n_normal, dtype=np.int32)
        
        # Combine
        X_train = np.vstack([X_threat, X_normal])
        y_train = np.hstack([y_threat, y_normal])
        
        logger.info(f"✓ Created balanced dataset:")
        logger.info(f"  - Total samples: {len(X_train)}")
        logger.info(f"  - Threat samples: {np.sum(y_train)}")
        logger.info(f"  - Normal samples: {np.sum(y_train == 0)}")
        
        return X_train, y_train


if __name__ == "__main__":
    # Test the loader
    logging.basicConfig(level=logging.INFO)
    
    loader = MordorDataLoader()
    
    # Load discovery events
    dataset_path = str(
        Path(__file__).resolve().parent.parent
        / "data"
        / "Security-Datasets-0.0.2"
        / "small_datasets"
        / "windows"
    )
    
    # Create training dataset
    X_train, y_train = loader.create_training_dataset(
        dataset_path=dataset_path,
        tactic='discovery',
        max_samples=1000
    )
    
    print(f"\n✓ Successfully created training dataset:")
    print(f"  Shape: {X_train.shape}")
    print(f"  Labels: {np.unique(y_train, return_counts=True)}")

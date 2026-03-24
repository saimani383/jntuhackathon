import os
import math
import psutil
from sklearn.ensemble import RandomForestClassifier

class MalwareBackend:
    def __init__(self):
        
        self.model = RandomForestClassifier(n_estimators=100)
        X = [[5000, 3.2, 0, 0], [150000, 7.8, 1, 3], [2000, 2.1, 0, 0], [80000, 7.5, 1, 2]]
        y = [0, 1, 0, 1] 
        self.model.fit(X, y)

    def calculate_entropy(self, file_path):
        try:
            with open(file_path, "rb") as f:
                data = f.read()
            if not data: return 0
            entropy = 0
            for x in range(256):
                p_x = data.count(x) / len(data)
                if p_x > 0:
                    entropy += - p_x * math.log(p_x, 2)
            return entropy
        except: return 0

    def extract_features(self, file_path):
        try:
            size = os.path.getsize(file_path)
            entropy = self.calculate_entropy(file_path)
            ext = os.path.splitext(file_path)[1].lower()
            ext_score = 1 if ext in ['.exe', '.bat', '.scr', '.dll', '.msi'] else 0
            
            
            patterns = [b'cmd', b'powershell', b'eval', b'exec']
            pattern_count = 0
            with open(file_path, "rb") as f:
                content = f.read(1024 * 5) # Scan first 5KB
                for p in patterns:
                    if p in content: pattern_count += 1
            
            return [size, entropy, ext_score, pattern_count]
        except:
            return None

    def check_for_usb(self):
        """Returns the drive path if a new removable drive is found."""
        for partition in psutil.disk_partitions():
            if 'removable' in partition.opts or partition.fstype == '':
                return partition.mountpoint
        return None

    def predict_file(self, features):
        """Returns 1 for Malware, 0 for Benign."""
        return self.model.predict([features])[0]
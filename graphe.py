import re
import matplotlib.pyplot as plt
import numpy as np
import sys

class SybilAnalyzer:
    def __init__(self, log_file):
        """
        Initialiser l'analyseur avec un fichier de log
        """
        self.log_file = log_file
        self.timestamps = []
        self.msg_deliv = []
        self.hop_counts = []
        self.latencies = []
        self.target_searches = []
        self.censored_searches = []
        self.successful_searches = []
        self.censorship_rates = []
        self.normal_counts = []
        self.sybil_counts = []
        
        # Distribution des nœuds - comparaison witness vs avec Sybils
        self.nodes_data_witness = []
        self.nodes_data_current = []
        
    def parse_logs(self):
        """
        Parser les logs CMD ligne par ligne
        """
        try:
            # Essayer plusieurs encodages
            encodings = ['utf-8', 'cp1252', 'latin-1', 'iso-8859-1']
            f = None
            
            for encoding in encodings:
                try:
                    f = open(self.log_file, 'r', encoding=encoding, errors='ignore')
                    print(f"✅ Fichier lu avec encodage: {encoding}\n")
                    break
                except UnicodeDecodeError:
                    continue
            
            if f is None:
                print("❌ Impossible de lire le fichier")
                return False
            
            # Parser ligne par ligne
            for line in f:
                # Ligne normale (hops et latence)
                if "[time=" in line and "[N=" in line:
                    self._parse_normal_stats(line)
                
                # Ligne Sybil
                elif "[SYBIL STATS]" in line:
                    self._parse_sybil_stats(line)
            
            f.close()
            
            # Parser la distribution des nœuds si disponible
            self._parse_nodes_distribution()
            
        except FileNotFoundError:
            print(f"❌ Fichier non trouve: {self.log_file}")
            return False
        except Exception as e:
            print(f"❌ Erreur: {e}")
            return False
        
        if len(self.timestamps) == 0:
            print("❌ Aucune donnee trouvee")
            return False
        
        print(f"✅ {len(self.timestamps)} snapshots charges")
        print(f"   - Donnees normales: {len(self.hop_counts)} entrees")
        print(f"   - Donnees Sybil: {len(self.censored_searches)} entrees\n")
        return True
    
    def _parse_normal_stats(self, line):
        """
        Parser: [time=2600000]:[N=5000 current nodes UP] [D=453,000000 msg deliv] 
                [20,000000 min h] [28,715232 average h] [52,000000 max h] 
                [1400 min l] [1982 msec average l] [3600 max l]
        """
        try:
            # Timestamp
            time_match = re.search(r'\[time=(\d+)\]', line)
            if time_match:
                self.timestamps.append(int(time_match.group(1)))
            
            # Messages delivered (remplacer virgule par point)
            msg_match = re.search(r'\[D=([\d,]+)\s+msg deliv\]', line)
            if msg_match:
                msg_val = msg_match.group(1).replace(',', '.')
                self.msg_deliv.append(float(msg_val))
            
            # Hop count average
            hops_match = re.search(r'\[([\d,]+)\s+average h\]', line)
            if hops_match:
                hops_val = hops_match.group(1).replace(',', '.')
                self.hop_counts.append(float(hops_val))
            
            # Latency average
            latency_match = re.search(r'\[(\d+)\s+msec average l\]', line)
            if latency_match:
                self.latencies.append(int(latency_match.group(1)))
        
        except Exception as e:
            pass
    
    def _parse_sybil_stats(self, line):
        """
        Parser: [SYBIL STATS] Normal nodes: 4900 | Sybil nodes: 100 | 
                Target searches: 2875 | Censored: 1510 (52,52%) | 
                Successful: 1364 | Failed: 0
        """
        try:
            # Normal nodes
            normal_match = re.search(r'Normal nodes:\s*(\d+)', line)
            if normal_match:
                self.normal_counts.append(int(normal_match.group(1)))
            
            # Sybil nodes
            sybil_match = re.search(r'Sybil nodes:\s*(\d+)', line)
            if sybil_match:
                self.sybil_counts.append(int(sybil_match.group(1)))
            
            # Target searches
            target_match = re.search(r'Target searches:\s*(\d+)', line)
            if target_match:
                self.target_searches.append(int(target_match.group(1)))
            
            # Censored (remplacer virgule par point pour le pourcentage)
            censored_match = re.search(r'Censored:\s*(\d+)\s*\(([\d,]+)%\)', line)
            if censored_match:
                self.censored_searches.append(int(censored_match.group(1)))
                rate_str = censored_match.group(2).replace(',', '.')
                self.censorship_rates.append(float(rate_str))
            
            # Successful searches
            successful_match = re.search(r'Successful:\s*(\d+)', line)
            if successful_match:
                self.successful_searches.append(int(successful_match.group(1)))
        
        except Exception as e:
            pass
    
    def _parse_nodes_distribution(self):
        """
        Parser le fichier nodes_distribution.csv généré par l'observer (avec Sybils)
        Et le fichier witness nodes_distribution_witness.csv (sans Sybils)
        Format: Timestamp,NodeId,Distance,Type
        """
        # Parser le fichier witness (sans Sybil)
        try:
            with open('nodes_distribution_witness.csv', 'r', encoding='utf-8') as f:
                lines = f.readlines()
                for line in lines[1:]:  # Ignorer l'en-tête
                    parts = line.strip().split(',')
                    if len(parts) >= 3:
                        try:
                            distance = int(parts[2])
                            self.nodes_data_witness.append(distance)
                        except ValueError:
                            pass
            
            print(f"✅ Fichier witness: {len(self.nodes_data_witness)} nœuds\n")
        
        except FileNotFoundError:
            print("⚠️  Fichier nodes_distribution_witness.csv non trouve\n")
        except Exception as e:
            print(f"⚠️  Erreur lors du parsing de witness: {e}\n")
        
        # Parser le fichier current (avec Sybils)
        try:
            with open('nodes_distribution.csv', 'r', encoding='utf-8') as f:
                lines = f.readlines()
                for line in lines[1:]:  # Ignorer l'en-tête
                    parts = line.strip().split(',')
                    if len(parts) >= 3:
                        try:
                            distance = int(parts[2])
                            self.nodes_data_current.append(distance)
                        except ValueError:
                            pass
            
            print(f"✅ Fichier current: {len(self.nodes_data_current)} nœuds\n")
        
        except FileNotFoundError:
            print("⚠️  Fichier nodes_distribution.csv non trouve (normal si run sans Sybil)\n")
        except Exception as e:
            print(f"⚠️  Erreur lors du parsing de current: {e}\n")
    
    def plot_censorship_rate(self):
        """Tracer le taux de censure"""
        if len(self.censorship_rates) == 0:
            return False
        
        time_subset = self.timestamps[:len(self.censorship_rates)]
        
        plt.figure(figsize=(12, 6))
        plt.plot(time_subset, self.censorship_rates, marker='o', linewidth=2.5, 
                markersize=5, color='#ff4444')
        plt.xlabel('Temps (ms)', fontsize=15, fontweight='bold')
        plt.ylabel('Taux de censure (%)', fontsize=15, fontweight='bold')
        plt.title('Evolution du taux de censure', fontsize=16, fontweight='bold')
        plt.grid(True, alpha=0.4)
        plt.ylim([0, 100])
        plt.tight_layout()
        plt.savefig('censorship_rate.png', dpi=300, bbox_inches='tight')
        print("✅ censorship_rate.png")
        plt.close()
        return True
    
    def plot_search_results(self):
        """Tracer les resultats de recherche"""
        if len(self.censored_searches) == 0:
            return False
        
        fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(15, 6))
        time_subset = self.timestamps[:len(self.censored_searches)]
        
        # Graphe 1: Barres finales
        categories = ['Censurees', 'Reussies']
        final_counts = [
            self.censored_searches[-1],
            self.successful_searches[-1] if self.successful_searches else 0
        ]
        colors = ['#ff6b6b', '#51cf66']
        
        ax1.bar(categories, final_counts, color=colors, edgecolor='black', linewidth=2, width=0.6)
        ax1.set_ylabel('Nombre de recherches', fontsize=14, fontweight='bold')
        ax1.set_title('Resultats finaux', fontsize=15, fontweight='bold')
        ax1.grid(True, alpha=0.3, axis='y')
        
        for i, count in enumerate(final_counts):
            ax1.text(i, count + 30, str(count), ha='center', fontweight='bold', fontsize=13)
        
        # Graphe 2: Evolution
        ax2.plot(time_subset, self.censored_searches[:len(time_subset)], 
                marker='o', label='Censurees', linewidth=2, markersize=4, color='#ff6b6b')
        ax2.plot(time_subset, self.successful_searches[:len(time_subset)], 
                marker='s', label='Reussies', linewidth=2, markersize=4, color='#51cf66')
        
        ax2.set_xlabel('Temps (ms)', fontsize=14, fontweight='bold')
        ax2.set_ylabel('Nombre de recherches', fontsize=14, fontweight='bold')
        ax2.set_title('Evolution des resultats', fontsize=15, fontweight='bold')
        ax2.legend(loc='upper left', fontsize=13)
        ax2.grid(True, alpha=0.3)
        
        plt.tight_layout()
        plt.savefig('search_results.png', dpi=300, bbox_inches='tight')
        print("✅ search_results.png")
        plt.close()
        return True
    
    def plot_network_composition(self):
        """Tracer la composition du reseau"""
        if len(self.normal_counts) == 0:
            return False
        
        time_subset = self.timestamps[:len(self.normal_counts)]
        
        plt.figure(figsize=(12, 6))
        ax = plt.gca()
        ax.stackplot(time_subset, self.normal_counts, self.sybil_counts,
                    labels=['Noeuds normaux', 'Noeuds Sybils'],
                    colors=['#4dabf7', '#ff6b6b'], alpha=0.8)
        
        ax.set_xlabel('Temps (ms)', fontsize=14, fontweight='bold')
        ax.set_ylabel('Nombre de noeuds', fontsize=14, fontweight='bold')
        ax.set_title('Composition du reseau', fontsize=16, fontweight='bold')
        ax.legend(loc='upper left', fontsize=13)
        ax.grid(True, alpha=0.3)
        
        plt.tight_layout()
        plt.savefig('network_composition.png', dpi=300, bbox_inches='tight')
        print("✅ network_composition.png")
        plt.close()
        return True
    
    def plot_performance_metrics(self):
        """Tracer hops et latence"""
        if len(self.hop_counts) == 0:
            return False
        
        fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(15, 6))
        time_subset = self.timestamps[:len(self.hop_counts)]
        
        # Hops
        ax1.plot(time_subset, self.hop_counts, marker='o', linewidth=2, 
                markersize=4, color='#4dabf7')
        ax1.set_xlabel('Temps (ms)', fontsize=14, fontweight='bold')
        ax1.set_ylabel('Nombre de hops moyen', fontsize=14, fontweight='bold')
        ax1.set_title('Evolution des hops', fontsize=15, fontweight='bold')
        ax1.grid(True, alpha=0.3)
        
        # Latency
        time_subset_lat = self.timestamps[:len(self.latencies)]
        ax2.plot(time_subset_lat, self.latencies, marker='s', linewidth=2, 
                markersize=4, color='#ffa500')
        ax2.set_xlabel('Temps (ms)', fontsize=14, fontweight='bold')
        ax2.set_ylabel('Latence moyenne (ms)', fontsize=14, fontweight='bold')
        ax2.set_title('Evolution de la latence', fontsize=15, fontweight='bold')
        ax2.grid(True, alpha=0.3)
        
        plt.tight_layout()
        plt.savefig('performance_metrics.png', dpi=300, bbox_inches='tight')
        print("✅ performance_metrics.png")
        plt.close()
        return True
    
    def plot_nodes_distribution(self):
        """Tracer la distribution des nœuds avec distance log - points reliés par ligne"""
        if len(self.nodes_data_witness) == 0 and len(self.nodes_data_current) == 0:
            print("⚠️  Pas de donnees de distribution disponibles")
            return False
        
        # Garder seulement les 20 nœuds les plus proches pour chaque dataset
        witness_closest_20 = sorted(self.nodes_data_witness)[:20] if self.nodes_data_witness else []
        current_closest_20 = sorted(self.nodes_data_current)[:20] if self.nodes_data_current else []
        
        fig, ax = plt.subplots(figsize=(14, 8))
        
        # Convertir les distances en log₂
        def to_log2(dist):
            return np.log2(float(dist)) if dist > 0 else 0
        
        witness_log = [to_log2(d) for d in witness_closest_20]
        current_log = [to_log2(d) for d in current_closest_20]
        
        # Créer des bins en log
        all_log_dist = witness_log + current_log
        if all_log_dist:
            min_log = min([d for d in all_log_dist if d > 0]) if any(d > 0 for d in all_log_dist) else 0
            max_log = max(all_log_dist)
            
            # 30 bins logarithmiques pour plus de résolution
            log_bins = np.linspace(min_log, max_log, 50)
            bin_centers = (log_bins[:-1] + log_bins[1:]) / 2
            
            # Compter les nœuds dans chaque bin pour witness et current
            witness_counts, _ = np.histogram(witness_log, bins=log_bins)
            current_counts, _ = np.histogram(current_log, bins=log_bins)
            
            # Tracer les points reliés par des lignes
            ax.plot(bin_centers, witness_counts, marker='o', linestyle='-', linewidth=2, 
                   markersize=8, label='TÉMOIN (sans Sybil)', color='#4dabf7', 
                   markeredgecolor='black', markeredgewidth=1.2)
            ax.plot(bin_centers, current_counts, marker='x', linestyle='-', linewidth=2, 
                   markersize=10, label='AVEC SYBIL', color='#ff6b6b', 
                   markeredgewidth=1.5)
        
        ax.set_xlabel('Distance log₂ avec la cible', fontsize=15, fontweight='bold')
        ax.set_ylabel('Nombre de nœuds (out of 20 closest)', fontsize=15, fontweight='bold')
        ax.set_title('Distribution des 20 nœuds les plus proches', 
                    fontsize=16, fontweight='bold')
        ax.legend(fontsize=14, loc='best')
        ax.grid(True, alpha=0.3, which='both')
        
        plt.tight_layout()
        plt.savefig('nodes_distribution.png', dpi=300, bbox_inches='tight')
        print("✅ nodes_distribution.png")
        plt.close()
        
        return True
    
    def generate_summary(self):
        """Generer un resume"""
        total_searches = self.target_searches[-1] if self.target_searches else 0
        censored = self.censored_searches[-1] if self.censored_searches else 0
        successful = self.successful_searches[-1] if self.successful_searches else 0
        censorship_rate = self.censorship_rates[-1] if self.censorship_rates else 0.0
        normal_nodes = self.normal_counts[-1] if self.normal_counts else 0
        sybil_nodes = self.sybil_counts[-1] if self.sybil_counts else 0
        
        summary = f"""
═════════════════════════════════════════════════════════════
         RESUME DE L'ATTAQUE SYBIL - STATISTIQUES FINALES
═════════════════════════════════════════════════════════════

📊 RECHERCHES CIBLEES:
   • Total: {total_searches}
   • Censurees (succes): {censored}
   • Reussies (echec attaque): {successful}
   • Taux de censure: {censorship_rate:.2f}%

🌐 COMPOSITION DU RESEAU (FINAL):
   • Noeuds normaux: {normal_nodes}
   • Noeuds Sybils: {sybil_nodes}
   • Ratio Sybil: {100*sybil_nodes/(normal_nodes+sybil_nodes):.2f}%

⏱️  PERFORMANCE (FINAL):
   • Hops moyen: {self.hop_counts[-1]:.2f}
   • Latence: {self.latencies[-1]} ms

═════════════════════════════════════════════════════════════
"""
        print(summary)
        with open('sybil_summary.txt', 'w', encoding='utf-8') as f:
            f.write(summary)
        print("✅ sybil_summary.txt\n")
    
    def generate_all_plots(self):
        """Generer tous les graphes"""
        print("🎨 Generation des graphes...\n")
        
        self.plot_censorship_rate()
        self.plot_search_results()
        self.plot_network_composition()
        self.plot_performance_metrics()
        self.plot_nodes_distribution()
        self.generate_summary()
        
        print("✅ Tous les graphes ont ete generes!\n")


if __name__ == "__main__":
    log_file = sys.argv[1] if len(sys.argv) > 1 else "resultats.txt"
    
    analyzer = SybilAnalyzer(log_file)
    if analyzer.parse_logs():
        analyzer.generate_all_plots()
    else:
        sys.exit(1)
package peersim.kademlia;

import java.io.BufferedWriter;
import java.io.File;
import java.io.FileWriter;
import java.io.IOException;
import java.math.BigInteger;

import peersim.config.Configuration;
import peersim.core.CommonState;
import peersim.core.Control;
import peersim.core.Network;
import peersim.core.Node;
import peersim.util.IncrementalStats;

/**
 * This class implements a simple observer of search time and hop average in finding a node in the network.
 * It also tracks Sybil attack statistics to measure censorship effectiveness.
 * 
 * @author Daniele Furlan, Maurizio Bonani
 * @version 1.0
 */
public class KademliaObserver implements Control {

    /**
     * keep statistics of the number of hops of every message delivered.
     */
    public static IncrementalStats hopStore = new IncrementalStats();

    /**
     * keep statistics of the time every message delivered.
     */
    public static IncrementalStats timeStore = new IncrementalStats();

    /**
     * keep statistic of number of message delivered
     */
    public static IncrementalStats msg_deliv = new IncrementalStats();

    /**
     * keep statistic of number of find operation
     */
    public static IncrementalStats find_op = new IncrementalStats();

    /**
     * ===== STATISTIQUES SYBIL =====
     * Nombre total de recherches ciblant la valeur Sybil
     */
    public static int targetSearchCount = 0;

    /**
     * Nombre de recherches ciblant la valeur Sybil qui ont été CENSURÉES
     * (tous les K plus proches voisins sont des Sybils)
     */
    public static int censoredSearchCount = 0;

    /**
     * Nombre de recherches ciblant la valeur Sybil qui ont ÉCHOUÉ à trouver
     * les données (pas de réponse des Sybils)
     */
    public static int failedSearchCount = 0;

    /**
     * Nombre de recherches ciblant la valeur Sybil qui ont réussi
     * (au moins un nœud non-Sybil trouvé parmi les K plus proches)
     */
    public static int successfulSearchCount = 0;

    /**
     * Taux de censure (censoredSearchCount / targetSearchCount)
     */
    public static double censorshipRate = 0.0;

    /**
     * Nombre total de nœuds Sybils dans le réseau
     */
    private int totalSybilNodes = 0;

    /**
     * Nombre de nœuds normaux dans le réseau
     */
    private int totalNormalNodes = 0;

    /**
     * Liste des K plus proches nœuds de la cible (calculée une fois)
     */
    public static java.util.HashSet<BigInteger> closestKNodes = new java.util.HashSet<>();

    /** Parameter of the protocol we want to observe */
    private static final String PAR_PROT = "protocol";

    /** Protocol id */
    private int pid;

    /** Prefix to be printed in output */
    private String prefix;

    /** Target node ID for distance calculation */
    private BigInteger targetNodeId = new BigInteger("409281074974745890872116138270055241252539876");

    public KademliaObserver(String prefix) {
        this.prefix = prefix;
        pid = Configuration.getPid(prefix + "." + PAR_PROT);
    }

    /**
     * Compte les nœuds Sybils et normaux dans le réseau
     */
    private void countNodeTypes() {
        this.totalSybilNodes = 0;
        this.totalNormalNodes = 0;

        for (int i = 0; i < Network.size(); i++) {
            Node n = Network.get(i);
            if (n.isUp()) {
                KademliaProtocol proto = (KademliaProtocol) n.getProtocol(pid);
                if (proto.isSybil()) {
                    this.totalSybilNodes++;
                } else {
                    this.totalNormalNodes++;
                }
            }
        }
    }

    /**
     * Calcule le taux de censure actuel
     */
    private void updateCensorshipRate() {
        if (targetSearchCount > 0) {
            this.censorshipRate = (double) censoredSearchCount / targetSearchCount;
        } else {
            this.censorshipRate = 0.0;
        }
    }

    /**
     * Calcule les K plus proches nœuds de la cible (une seule fois)
     * et les stocke dans closestKNodes
     */
    private void calculateClosestKNodes() {
        if (!closestKNodes.isEmpty()) {
            return; // Déjà calculé
        }

        // Créer une liste de tous les nœuds avec leur distance à la cible
        java.util.List<java.util.AbstractMap.SimpleEntry<BigInteger, BigInteger>> nodeDistances = 
            new java.util.ArrayList<>();

        for (int i = 0; i < Network.size(); i++) {
            Node n = Network.get(i);
            if (n.isUp()) {
                KademliaProtocol proto = (KademliaProtocol) n.getProtocol(pid);
                BigInteger distance = Util.distance(proto.nodeId, targetNodeId);
                nodeDistances.add(new java.util.AbstractMap.SimpleEntry<>(proto.nodeId, distance));
            }
        }

        // Trier par distance
        nodeDistances.sort((a, b) -> a.getValue().compareTo(b.getValue()));

        // Prendre les K plus proches
        int k = KademliaCommonConfig.K;
        for (int i = 0; i < Math.min(k, nodeDistances.size()); i++) {
            closestKNodes.add(nodeDistances.get(i).getKey());
        }

        System.err.println("[OBSERVER] Calculated " + closestKNodes.size() + " closest nodes to target");
    }

    /**
     * Exporte la distribution des nœuds autour de la cible
     * Crée un fichier CSV: NodeId,Distance,Type,Timestamp
     */
    private void exportNodesDistribution() {
        try {
            String filename = "nodes_distribution.csv";
            
            // Nettoyer l'ancien fichier au démarrage (première exportation)
            if (CommonState.getTime() == 3500000) {
                File f = new File(filename);
                if (f.exists()) {
                    f.delete();
                }
            }
            
            BufferedWriter writer = new BufferedWriter(new FileWriter(filename, true));
            
            // Entête (une seule fois)
            File f = new File(filename);
            if (!f.exists() || f.length() == 0) {
                writer.write("Timestamp,NodeId,Distance,Type\n");
            }
            
            long currentTime = CommonState.getTime();
            
            // Exporter chaque nœud
            for (int i = 0; i < Network.size(); i++) {
                Node n = Network.get(i);
                if (n.isUp()) {
                    KademliaProtocol proto = (KademliaProtocol) n.getProtocol(pid);
                    BigInteger nodeId = proto.nodeId;
                    
                    // Calculer la distance XOR avec la cible
                    BigInteger distance = Util.distance(nodeId, targetNodeId);
                    
                    // Déterminer le type
                    String type = proto.isSybil() ? "Sybil" : "Normal";
                    
                    // Écrire: Time,NodeId,Distance,Type
                    writer.write(String.format("%d,%s,%s,%s\n", 
                        currentTime, nodeId, distance, type));
                }
            }
            
            writer.close();
            System.err.println("[EXPORT] Distribution exportée à " + filename);
            
        } catch (IOException e) {
            System.err.println("[ERROR] Impossible d'exporter la distribution: " + e.getMessage());
        }
    }


    public boolean execute() {
        // get the real network size
        int sz = Network.size();
        for (int i = 0; i < Network.size(); i++)
            if (!Network.get(i).isUp())
                sz--;

        // Calculer les K plus proches nœuds une seule fois
        calculateClosestKNodes();

        // Compter les types de nœuds
        countNodeTypes();
        updateCensorshipRate();

        // Affichage des statistiques normales
        String s = String.format(
            "[time=%d]:[N=%d current nodes UP] [D=%f msg deliv] [%f min h] [%f average h] [%f max h] [%d min l] [%d msec average l] [%d max l]",
            CommonState.getTime(), sz, msg_deliv.getSum(), hopStore.getMin(), hopStore.getAverage(),
            hopStore.getMax(), (int) timeStore.getMin(), (int) timeStore.getAverage(), (int) timeStore.getMax());

        // Affichage des statistiques Sybil
        String sybilStats = String.format(
            "[SYBIL STATS] Normal nodes: %d | Sybil nodes: %d | Target searches: %d | Censored: %d (%.2f%%) | Successful: %d | Failed: %d",
            this.totalNormalNodes, this.totalSybilNodes, targetSearchCount, censoredSearchCount,
            censorshipRate * 100, successfulSearchCount, failedSearchCount);

        System.err.println(s);
        System.err.println(sybilStats);

        // À la fin de la simulation, écrire les statistiques dans des fichiers
        if (CommonState.getTime() == 3500000) {
            exportNodesDistribution();
        }

        return false;
    }
}
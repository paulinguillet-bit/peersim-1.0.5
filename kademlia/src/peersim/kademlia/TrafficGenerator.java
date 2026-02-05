package peersim.kademlia;

import java.math.BigInteger;
import peersim.config.Configuration;
import peersim.core.CommonState;
import peersim.core.Control;
import peersim.core.Network;
import peersim.core.Node;
import peersim.edsim.EDSimulator;

/**
 * This control generates random search traffic from nodes to random destination node.
 * 
 * @author Daniele Furlan, Maurizio Bonani
 * @version 1.0
 */

// ______________________________________________________________________________________________
public class TrafficGenerator implements Control {

	// ______________________________________________________________________________________________
	/**
	 * MSPastry Protocol to act
	 */
	private final static String PAR_PROT = "protocol";


	private final static String PAR_TARGET_ID = "sybil_target";

    // Target NodeId for Sybil 
    private BigInteger targetNodeId = null;

	/**
	 * MSPastry Protocol ID to act
	 */
	private final int pid;

	// ______________________________________________________________________________________________
    public TrafficGenerator(String prefix) {
        pid = Configuration.getPid(prefix + "." + PAR_PROT);
        
        // Récupérer la cible Sybil si elle existe
        String targetIdStr = Configuration.getString(prefix + ".sybil_target", "");
        if (!targetIdStr.isEmpty()) {
            try {
                this.targetNodeId = new BigInteger(targetIdStr);
            } catch (Exception e) {
                System.err.println("Warning: Invalid sybil_target in configuration");
                this.targetNodeId = null;
            }
        }
    }

	// ______________________________________________________________________________________________
	/**
	 * generates a random find node message, by selecting randomly the destination.
	 * 
	 * @return Message
	 */
	private Message generateFindNodeMessage() {
		Message m = Message.makeFindNode("Automatically Generated Traffic");
		m.timestamp = CommonState.getTime();

		// existing active destination node
		Node n = Network.get(CommonState.r.nextInt(Network.size()));
		while (!n.isUp()) {
			n = Network.get(CommonState.r.nextInt(Network.size()));
		}
		m.dest = ((KademliaProtocol) (n.getProtocol(pid))).nodeId;

		return m;
	}

	/**
     * Generates a find node message targeting the Sybil target value.
     * This is used to test if the target value is censored by Sybil nodes.
     * 
     * @return Message
     */
    private Message generateTargetSearchMessage() {
        Message m = Message.makeFindNode("Target Search");
        m.timestamp = CommonState.getTime();
        
        // Set destination to the target NodeId
        if (this.targetNodeId != null) {
            m.dest = this.targetNodeId;
        } else {
            // Fallback to random search if target not set
            return generateFindNodeMessage();
        }
        
        return m;
    }

    // ______________________________________________________________________________________________
    /**
     * Every call of this control generates and sends a message.
     * it searches for the Sybil target.
     * Otherwise, it performs a random search.
     * 
     * @return boolean
     */
    public boolean execute() {
        Node start;
        do {
            start = Network.get(CommonState.r.nextInt(Network.size()));
        } while ((start == null) || (!start.isUp()));

        // Decide whether to search for the target or a random node
        Message message;
        if (this.targetNodeId != null && CommonState.r.nextDouble() < 0.8) {
            // Generate a targeted search toward the Sybil target
            message = generateTargetSearchMessage();
        } else {
            // Generate a random search
            message = generateFindNodeMessage();
        }

        // send message
        EDSimulator.add(0, message, start, pid);

        return false;
    }

	// ______________________________________________________________________________________________

} // End of class
// ______________________________________________________________________________________________

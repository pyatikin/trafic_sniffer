package com.pyatkin;

import org.pcap4j.core.*;

import java.io.IOException;
import java.net.*;
import java.nio.ByteBuffer;
import java.util.*;
import java.util.concurrent.*;

public class TrafficSniffer {

    private static final int DEFAULT_TIMEOUT_SEC = 60;
    private static final int SNAPLEN = 65536;
    private static final int READ_TIMEOUT = 10;

    private PcapHandle handle;
    private DatagramSocket socket;
    private volatile boolean running = false;
    private ScheduledExecutorService scheduler;
    private ExecutorService executor;

    // Client management for incoming mode
    private final Map<ClientKey, ClientSession> clients = new ConcurrentHashMap<>();

    public static void main(String[] args) {
        try {
            if (args.length > 0 && args[0].equals("--list-interfaces")) {
                listInterfaces();
                return;
            }

            TrafficSniffer sniffer = new TrafficSniffer();
            sniffer.parseArgumentsAndStart(args);

        } catch (Exception e) {
            System.err.println("Error: " + e.getMessage());
            printUsage();
            System.exit(1);
        }
    }

    private void parseArgumentsAndStart(String[] args) throws Exception {
        if (args.length < 2) {
            printUsage();
            System.exit(1);
        }

        String interfaceName = args[0];
        String mode = args[1];

        String filter = "";
        int timeoutSec = DEFAULT_TIMEOUT_SEC;

        // Parse additional arguments
        for (int i = 2; i < args.length; i++) {
            if (args[i].equals("--filter") && i + 1 < args.length) {
                filter = args[++i];
            } else if (args[i].equals("--timeout") && i + 1 < args.length) {
                timeoutSec = Integer.parseInt(args[++i]);
            }
        }

        if (mode.startsWith("outgoing:")) {
            String[] parts = mode.substring(9).split(":");
            if (parts.length != 2) {
                throw new IllegalArgumentException("Invalid outgoing format. Use: outgoing:IP:PORT");
            }
            String targetIp = parts[0];
            int targetPort = Integer.parseInt(parts[1]);
            startOutgoingMode(interfaceName, filter, targetIp, targetPort);

        } else if (mode.startsWith("incoming:")) {
            int listenPort = Integer.parseInt(mode.substring(9));
            startIncomingMode(interfaceName, filter, listenPort, timeoutSec);

        } else {
            throw new IllegalArgumentException("Invalid mode. Use: outgoing:IP:PORT or incoming:PORT");
        }
    }

    private static void listInterfaces() throws PcapNativeException {
        List<PcapNetworkInterface> devices = Pcaps.findAllDevs();

        System.out.println("Available network interfaces:");
        System.out.println("=" .repeat(60));

        for (int i = 0; i < devices.size(); i++) {
            PcapNetworkInterface device = devices.get(i);
            System.out.printf("%d. %s\n", i + 1, device.getName());
            System.out.printf("   Description: %s\n",
                    device.getDescription() != null ? device.getDescription() : "N/A");

            List<PcapAddress> addresses = device.getAddresses();
            if (!addresses.isEmpty()) {
                System.out.println("   Addresses:");
                for (PcapAddress addr : addresses) {
                    if (addr.getAddress() != null) {
                        System.out.printf("     - %s\n", addr.getAddress().getHostAddress());
                    }
                }
            }
            System.out.println();
        }
    }

    private void startOutgoingMode(String interfaceName, String filter,
                                   String targetIp, int targetPort) throws Exception {
        System.out.println("Starting in OUTGOING mode");
        System.out.printf("Interface: %s\n", interfaceName);
        System.out.printf("Target: %s:%d\n", targetIp, targetPort);
        System.out.printf("Filter: %s\n", filter.isEmpty() ? "(none)" : filter);

        InetAddress targetAddress = InetAddress.getByName(targetIp);
        socket = new DatagramSocket();

        initPcap(interfaceName, filter);
        running = true;

        // Capture and forward packets
        PacketListener listener = packet -> {
            if (!running) return;

            try {
                byte[] tzspPacket = encapsulateInTZSP(packet.getRawData());
                DatagramPacket dgram = new DatagramPacket(
                        tzspPacket, tzspPacket.length, targetAddress, targetPort);
                socket.send(dgram);
            } catch (IOException e) {
                System.err.println("Failed to send packet: " + e.getMessage());
            }
        };

        System.out.println("Capturing and forwarding traffic...");
        handle.loop(-1, listener);
    }

    private void startIncomingMode(String interfaceName, String filter,
                                   int listenPort, int timeoutSec) throws Exception {
        System.out.println("Starting in INCOMING mode");
        System.out.printf("Interface: %s\n", interfaceName);
        System.out.printf("Listen port: %d\n", listenPort);
        System.out.printf("Client timeout: %d seconds\n", timeoutSec);
        System.out.printf("Filter: %s\n", filter.isEmpty() ? "(none)" : filter);

        socket = new DatagramSocket(listenPort);
        scheduler = Executors.newScheduledThreadPool(2);
        executor = Executors.newCachedThreadPool();

        initPcap(interfaceName, filter);
        running = true;

        // Start UDP listener thread
        executor.submit(() -> listenForClients(timeoutSec));

        // Start packet capture thread
        executor.submit(() -> {
            try {
                PacketListener listener = packet -> {
                    if (!running) return;
                    byte[] tzspPacket = encapsulateInTZSP(packet.getRawData());
                    broadcastToClients(tzspPacket);
                };

                handle.loop(-1, listener);
            } catch (Exception e) {
                System.err.println("Capture error: " + e.getMessage());
            }
        });

        System.out.println("Listening for client connections...");

        // Keep main thread alive
        while (running) {
            Thread.sleep(1000);
        }
    }

    private void listenForClients(int timeoutSec) {
        byte[] buffer = new byte[1024];

        while (running) {
            try {
                DatagramPacket packet = new DatagramPacket(buffer, buffer.length);
                socket.receive(packet);

                InetAddress clientIp = packet.getAddress();
                int clientPort = packet.getPort();
                ClientKey key = new ClientKey(clientIp, clientPort);

                ClientSession session = clients.get(key);

                if (session == null) {
                    // New client
                    session = new ClientSession(clientIp, clientPort);
                    clients.put(key, session);
                    System.out.printf("New client connected: %s:%d\n", clientIp.getHostAddress(), clientPort);
                } else {
                    // Reset timeout for existing client
                    session.cancelTimeout();
                }

                // Schedule timeout
                final ClientSession finalSession = session;
                ScheduledFuture<?> timeoutTask = scheduler.schedule(() -> {
                    clients.remove(key);
                    System.out.printf("Client timeout: %s:%d\n", clientIp.getHostAddress(), clientPort);
                }, timeoutSec, TimeUnit.SECONDS);

                session.setTimeoutTask(timeoutTask);

            } catch (IOException e) {
                if (running) {
                    System.err.println("UDP receive error: " + e.getMessage());
                }
            }
        }
    }

    private void broadcastToClients(byte[] tzspPacket) {
        for (ClientSession session : clients.values()) {
            try {
                DatagramPacket packet = new DatagramPacket(
                        tzspPacket, tzspPacket.length,
                        session.address, session.port);
                socket.send(packet);
            } catch (IOException e) {
                System.err.println("Failed to send to client: " + e.getMessage());
            }
        }
    }

    private void initPcap(String interfaceName, String filter) throws Exception {
        PcapNetworkInterface device = findInterface(interfaceName);

        if (device == null) {
            throw new IllegalArgumentException("Interface not found: " + interfaceName);
        }

        handle = device.openLive(SNAPLEN,
                PcapNetworkInterface.PromiscuousMode.PROMISCUOUS, READ_TIMEOUT);

        if (!filter.isEmpty()) {
            handle.setFilter(filter, BpfProgram.BpfCompileMode.OPTIMIZE);
        }
    }

    private PcapNetworkInterface findInterface(String name) throws PcapNativeException {
        List<PcapNetworkInterface> devices = Pcaps.findAllDevs();

        for (PcapNetworkInterface device : devices) {
            if (device.getName().equals(name)) {
                return device;
            }
        }
        return null;
    }

    private byte[] encapsulateInTZSP(byte[] rawPacket) {
        ByteBuffer buffer = ByteBuffer.allocate(5 + rawPacket.length);

        buffer.put((byte) 0x01); // Version
        buffer.put((byte) 0x00); // Type: RX packet
        buffer.putShort((short) 0x0001); // Protocol: Ethernet
        buffer.put((byte) 0x01); // End tag

        buffer.put(rawPacket);

        return buffer.array();
    }

    private static void printUsage() {
        System.out.println("Usage:");
        System.out.println("  List interfaces:");
        System.out.println("    java TrafficSniffer --list-interfaces");
        System.out.println();
        System.out.println("  Outgoing mode:");
        System.out.println("    java TrafficSniffer <interface> outgoing:<IP>:<PORT> [--filter <filter>]");
        System.out.println();
        System.out.println("  Incoming mode:");
        System.out.println("    java TrafficSniffer <interface> incoming:<PORT> [--filter <filter>] [--timeout <seconds>]");
        System.out.println();
        System.out.println("Examples:");
        System.out.println("  java TrafficSniffer eth0 outgoing:192.168.1.100:37008 --filter \"tcp port 80\"");
        System.out.println("  java TrafficSniffer wlan0 incoming:37008 --timeout 120");
    }

    // Inner classes
    private static class ClientKey {
        final InetAddress address;
        final int port;

        ClientKey(InetAddress address, int port) {
            this.address = address;
            this.port = port;
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) return true;
            if (!(o instanceof ClientKey)) return false;
            ClientKey that = (ClientKey) o;
            return port == that.port && address.equals(that.address);
        }

        @Override
        public int hashCode() {
            return Objects.hash(address, port);
        }
    }

    private static class ClientSession {
        final InetAddress address;
        final int port;
        private ScheduledFuture<?> timeoutTask;

        ClientSession(InetAddress address, int port) {
            this.address = address;
            this.port = port;
        }

        void setTimeoutTask(ScheduledFuture<?> task) {
            this.timeoutTask = task;
        }

        void cancelTimeout() {
            if (timeoutTask != null) {
                timeoutTask.cancel(false);
            }
        }
    }
}
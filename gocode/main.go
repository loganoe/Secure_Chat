package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"time"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	dht "github.com/libp2p/go-libp2p-kad-dht"
	pubsub "github.com/libp2p/go-libp2p-pubsub"
	"github.com/multiformats/go-multiaddr"
)

// Constants for file and network settings.
const (
	privKeyFile    = "private_key"
	chatHistoryDir = "chat_history"
)

// Global variables to store user and chat information.
var (
	myUsername string
	chatRoom   string
)

func main() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	host, err := initHost(ctx)
	if err != nil {
		log.Fatal(err)
	}

	fmt.Printf("Your Permanent Peer ID is: %s\n", host.ID().String())
	fmt.Printf("Your Multiaddress is: %s\n", host.Addrs()[0].String())

	getUserInfoAndChatRoom()

	ps, err := setupPubSub(ctx, host)
	if err != nil {
		log.Fatal(err)
	}
	
	fmt.Printf("You have joined the chat room '%s'. Start typing messages.\n", chatRoom)
	fmt.Print("> ")

	reader := bufio.NewReader(os.Stdin)
	for {
		input, _ := reader.ReadString('\n')
		input = strings.TrimSpace(input)
		if input == "" {
			continue
		}

		message := fmt.Sprintf("[%s]: %s", myUsername, input)
		saveMessage(chatRoom, message)

		if err := ps.Publish(chatRoom, []byte(message)); err != nil {
			log.Println("Error publishing message:", err)
		}
		fmt.Print("> ")
	}
}

func initHost(ctx context.Context) (host.Host, error) {
	var privKey crypto.PrivKey
	if _, err := os.Stat(privKeyFile); os.IsNotExist(err) {
		privKey, _, err = crypto.GenerateEd25519Key(rand.Reader)
		if err != nil {
			return nil, err
		}
		keyBytes, err := crypto.MarshalPrivateKey(privKey)
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(privKeyFile, keyBytes, 0600); err != nil {
			return nil, err
		}
		log.Println("Generated new permanent private key and saved to", privKeyFile)
	} else {
		keyBytes, err := os.ReadFile(privKeyFile)
		if err != nil {
			return nil, err
		}
		privKey, err = crypto.UnmarshalPrivateKey(keyBytes)
		if err != nil {
			return nil, err
		}
		log.Println("Loaded existing private key from", privKeyFile)
	}

	host, err := libp2p.New(
		libp2p.Identity(privKey),
		libp2p.ListenAddrs(multiaddr.StringCast("/ip4/0.0.0.0/tcp/0")),
		libp2p.EnableRelay(),
		libp2p.EnableNATService(),
	)
	if err != nil {
		return nil, err
	}

	bootstrapPeers := make([]peer.AddrInfo, len(dht.DefaultBootstrapPeers))
	for i, addr := range dht.DefaultBootstrapPeers {
		peerInfo, err := peer.AddrInfoFromP2pAddr(addr)
		if err != nil {
			return nil, err
		}
		bootstrapPeers[i] = *peerInfo
	}

	kademliaDHT, err := dht.New(ctx, host, dht.Mode(dht.ModeServer), dht.BootstrapPeers(bootstrapPeers...))
	if err != nil {
		return nil, err
	}

	log.Println("Bootstrapping the DHT...")
	if err := kademliaDHT.Bootstrap(ctx); err != nil {
		return nil, err
	}
	log.Println("DHT bootstrapped successfully!")
	log.Println("Waiting for the network to settle...")
	time.Sleep(20 * time.Second) // Increased sleep duration for better reliability.

	return host, nil
}

func getUserInfoAndChatRoom() {
	reader := bufio.NewReader(os.Stdin)
	fmt.Print("Enter your username: ")
	myUsername, _ = reader.ReadString('\n')
	myUsername = strings.TrimSpace(myUsername)
	if myUsername == "" {
		myUsername = "Anonymous"
	}

	fmt.Print("Enter the name of the chat room to join (e.g., 'general'): ")
	chatRoom, _ = reader.ReadString('\n')
	chatRoom = strings.TrimSpace(chatRoom)
	if chatRoom == "" {
		chatRoom = "general"
	}
}

func setupPubSub(ctx context.Context, host host.Host) (*pubsub.PubSub, error) {
	ps, err := pubsub.NewGossipSub(ctx, host)
	if err != nil {
		return nil, err
	}

	topic, err := ps.Join(chatRoom)
	if err != nil {
		return nil, err
	}

	sub, err := topic.Subscribe()
	if err != nil {
		return nil, err
	}
	
	loadHistory(chatRoom)

	go func() {
		for {
			msg, err := sub.Next(ctx)
			if err != nil {
				if err != io.EOF {
					log.Println("Error reading from PubSub:", err)
				}
				return
			}
			if msg.ReceivedFrom != host.ID() {
				message := string(msg.Data)
				log.Println("Received a message:", message)
				fmt.Printf("\n%s\n> ", message)
				saveMessage(chatRoom, message)
			}
		}
	}()

	log.Println("Successfully subscribed to chat topic:", chatRoom)
	return ps, nil
}

func saveMessage(topicName, message string) {
	if _, err := os.Stat(chatHistoryDir); os.IsNotExist(err) {
		os.Mkdir(chatHistoryDir, 0755)
	}
	
	filename := fmt.Sprintf("%s/%s_chat.txt", chatHistoryDir, topicName)
	file, err := os.OpenFile(filename, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		log.Printf("Failed to open chat history file %s: %v\n", filename, err)
		return
	}
	defer file.Close()

	if _, err := file.WriteString(message + "\n"); err != nil {
		log.Printf("Failed to write to chat history file: %v\n", err)
	}
}

func loadHistory(topicName string) {
	filename := fmt.Sprintf("%s/%s_chat.txt", chatHistoryDir, topicName)
	if _, err := os.Stat(filename); os.IsNotExist(err) {
		log.Printf("No existing chat history found for room '%s'.", topicName)
		return
	}

	data, err := os.ReadFile(filename)
	if err != nil {
		log.Printf("Failed to read chat history: %v\n", err)
		return
	}

	fmt.Printf("\n--- Chat History for '%s' ---\n", topicName)
	fmt.Print(string(data))
	fmt.Println("--- End of History ---")
}
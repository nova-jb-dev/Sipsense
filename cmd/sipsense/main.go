package main

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/google/gopacket"
	"github.com/google/gopacket/pcapgo"
)

func main() {
	// Check for File
	if len(os.Args) < 2 {
		fmt.Println("Error: No file detected.")
		fmt.Println("Usage: sipsense <path-to-file>")
		os.Exit(1)
	}

	filePath := os.Args[1]

	//Open file
	f, err := os.Open(filePath)
	if err != nil {
		fmt.Printf("Error opening file: %v\n", err)
		os.Exit(1)
	}

	defer f.Close()

	// mbyte = a list of bytes 4 long
	mbyte := make([]uint8, 4)
	_, err = f.Read(mbyte)
	if err != nil {
		fmt.Printf("Error reading header: %v\n", err)
		os.Exit(1)
	}

	//Rewinding file so pcapgo can read header
	_, err = f.Seek(0, io.SeekStart)
	if err != nil {
		fmt.Printf("Error rewinding file: %v\n", err)
		os.Exit(1)
	}

	// declaring packet source
	var packetSource *gopacket.PacketSource

	// Check if file type is supported pcap file
	header := fmt.Sprintf("%x", mbyte)
	if header == "0a0d0d0a" { //pcapng files
		fmt.Println("File Type: PCAPNG")
		r, err := pcapgo.NewNgReader(f, pcapgo.DefaultNgReaderOptions)
		if err != nil {
			fmt.Printf("Error reading PCAPNG: %v\n", err)
			os.Exit(1)
		}
		packetSource = gopacket.NewPacketSource(r, r.LinkType())
	} else if header == "d4c3b2a1" || header == "a1b2c3d4" || header == "4d3cb2a1" || header == "a1b23c4d" { //pcap files
		fmt.Println("File Type: PCAP")
		r, err := pcapgo.NewReader(f)
		if err != nil {
			fmt.Printf("Error reading PCAP: %v\n", err)
			os.Exit(1)
		}
		packetSource = gopacket.NewPacketSource(r, r.LinkType())
	} else {
		fmt.Println("Not a valid PCAP file")
		os.Exit(1)
	}

	//looping file to find number of SIP packets
	totalPack := 0
	sipPackCount := 0

	for packet := range packetSource.Packets() {
		totalPack++

		// Filtering UDP/TCP Layer 4 transport traffic
		transport := packet.TransportLayer()
		if transport == nil {
			continue
		}

		// Turn the raw payload bytes into text and check if it's SIP
		payload := string(transport.LayerPayload())
		if strings.Contains(payload, "SIP/2.0") {
			sipPackCount++
			firstLine, _, _ := strings.Cut(payload, "\n")
			firstLine = strings.TrimRight(firstLine, "\r")
			//Analyse src, dest, time of packet.
			ts := packet.Metadata().Timestamp.Format("15:04:05.000")
			src, dst := getSrcDest(packet)
			fmt.Printf("[%d] %s | %s -> %s | %s\n", totalPack, ts, src, dst, firstLine) //print Packet number, time, src addr+port, dest addr+port, packet
		}
	}

	fmt.Printf("\nScanned %d packets, found %d SIP packets.\n", totalPack, sipPackCount)
}

func getSrcDest(packet gopacket.Packet) (string, string) {
	netLayer := packet.NetworkLayer()     //L3 of packet scanned
	transLayer := packet.TransportLayer() //L4 of packet scanned
	if netLayer == nil || transLayer == nil {
		return "unknown", "unknown"
	}

	netFlow := netLayer.NetworkFlow()       //L3 Addresses
	transFlow := transLayer.TransportFlow() //L4 Ports

	src := fmt.Sprintf("%s:%s", netFlow.Src().String(), transFlow.Src().String())  //Source address + port
	dest := fmt.Sprintf("%s:%s", netFlow.Dst().String(), transFlow.Dst().String()) //Destination address + port
	return src, dest                                                               //Returns values of src, dest
}

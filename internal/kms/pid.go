package kms

import (
	"crypto/rand"
	"encoding/binary"
	"time"
)

// buildTime is the fallback "now" used if the system clock predates vlmcsd's
// build time (2018-10-07T13:53:31Z).
const buildTime = int64(1538922811)

// LcidList is the list of valid language identifiers usable in a generated ePID.
var lcidList = []uint16{
	1078, 1052, 1025, 2049, 3073, 4097, 5121, 6145, 7169, 8193, 9217, 10241, 11265, 12289, 13313, 14337, 15361, 16385,
	1067, 1068, 2092, 1069, 1059, 1093, 5146, 1026, 1027, 1028, 2052, 3076, 4100, 5124, 1050, 4122, 1029, 1030, 1125, 1043, 2067,
	1033, 2057, 3081, 4105, 5129, 6153, 7177, 8201, 9225, 10249, 11273, 12297, 13321, 1061, 1080, 1065, 1035, 1036, 2060,
	3084, 4108, 5132, 6156, 1079, 1110, 1031, 2055, 3079, 4103, 5127, 1032, 1095, 1037, 1081, 1038, 1039, 1057, 1040, 2064, 1041, 1099,
	1087, 1111, 1042, 1088, 1062, 1063, 1071, 1086, 2110, 1100, 1082, 1153, 1102, 1104, 1044, 2068, 1045, 1046, 2070,
	1094, 1131, 2155, 3179, 1048, 1049, 9275, 4155, 5179, 3131, 1083, 2107, 8251, 6203, 7227, 1103, 2074, 6170, 3098,
	7194, 1051, 1060, 1034, 2058, 3082, 4106, 5130, 6154, 7178, 8202, 9226, 10250, 11274, 12298, 13322, 14346, 15370, 16394,
	17418, 18442, 19466, 20490, 1089, 1053, 2077, 1114, 1097, 1092, 1098, 1054, 1074, 1058, 1056, 1091, 2115, 1066, 1106, 1076, 1077,
}

func randUint32() uint32 {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return uint32(time.Now().UnixNano())
	}
	return binary.LittleEndian.Uint32(b[:])
}

// randRange returns a pseudo-random integer in [min, max).
func randRange(min, max uint32) uint32 {
	if max <= min {
		return min
	}
	return randUint32()%(max-min) + min
}

// randRange64 returns a pseudo-random integer in [min, max).
func randRange64(min, max int64) int64 {
	if max <= min {
		return min
	}
	d := uint64(max - min)
	r := uint64(randUint32())<<32 | uint64(randUint32())
	return min + int64(r%d)
}

// generateRandomPid builds a random ePID for the given csvlk index.
func (d *Data) generateRandomPid(index int, lang uint16, hostBuild int32) string {
	if hostBuild == 0 {
		hostBuild = d.HostBuilds[randRange(0, uint32(len(d.HostBuilds)))].BuildNumber
	}
	csvlk := d.Csvlk[index]
	keyID := randRange(csvlk.MinKeyID, csvlk.MaxKeyID)

	if lang < 1 {
		lang = lcidList[randRange(0, uint32(len(lcidList)))]
	}

	platformID := d.platformID(hostBuild)
	minTime := csvlk.ReleaseDate
	if hb := d.releaseDate(hostBuild); hb > minTime {
		minTime = hb
	}
	maxTime := time.Now().Unix()
	if maxTime < buildTime {
		maxTime = buildTime
	}
	kmsTime := randRange64(minTime, maxTime)
	t := time.Unix(kmsTime, 0).UTC()

	return fixedDigits(int(platformID), 5) + "-" +
		fixedDigits(int(csvlk.GroupID), 5) + "-" +
		fixedDigits(int(keyID/1000000), 3) + "-" +
		fixedDigits(int(keyID%1000000), 6) + "-03-" +
		itoa(int(lang)) + "-" +
		itoa(int(hostBuild)) + ".0000-" +
		fixedDigits(t.YearDay(), 3) +
		fixedDigits(t.Year(), 4)
}

// fixedDigits zero-pads i to the given width.
func fixedDigits(i, width int) string {
	buf := []byte{}
	for w := width; w > 0; w-- {
		buf = append(buf, byte('0'+i%10))
		i /= 10
	}
	// reverse
	for a, b := 0, len(buf)-1; a < b; a, b = a+1, b-1 {
		buf[a], buf[b] = buf[b], buf[a]
	}
	return string(buf)
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	neg := i < 0
	if neg {
		i = -i
	}
	var buf [32]byte
	pos := len(buf)
	for i > 0 {
		pos--
		buf[pos] = byte('0' + i%10)
		i /= 10
	}
	if neg {
		pos--
		buf[pos] = '-'
	}
	return string(buf[pos:])
}

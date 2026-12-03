package prometheus

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"maps"
	"slices"
	"strings"
)

func writeMulti(dst io.Writer, b ...[]byte) error {
	for _, buf := range b {
		if _, err := dst.Write(buf); err != nil {
			return err
		}
	}
	return nil
}

// RelabelTextStream relabels a prometheus text stream by adding additional labels to each metric.
func RelabelTextStream(dst io.Writer, src io.Reader, addLabels map[string]string) error {
	if len(addLabels) == 0 {
		_, err := io.Copy(dst, src)
		return err
	}

	var labelsBuilder strings.Builder
	for _, k := range slices.Sorted(maps.Keys(addLabels)) {
		v := addLabels[k]
		if labelsBuilder.Len() > 0 {
			labelsBuilder.WriteByte(',')
		}
		labelsBuilder.WriteString(k)
		labelsBuilder.WriteString("=\"")
		labelsBuilder.WriteString(v)
		labelsBuilder.WriteString("\"")
	}
	addedLabels := []byte(labelsBuilder.String())

	r := bufio.NewReader(src)

	for {
		line, err := r.ReadSlice('\n')
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}

		if len(line) == 0 || line[0] == '#' {
			if _, err := dst.Write(line); err != nil {
				return err
			}
			continue
		}

		firstSpaceIdx := bytes.IndexByte(line, ' ')
		openBraceIdx := bytes.IndexByte(line, '{')

		if openBraceIdx == -1 || (firstSpaceIdx != -1 && firstSpaceIdx < openBraceIdx) {
			if firstSpaceIdx == -1 {
				if _, err := dst.Write(line); err != nil {
					return err
				}
				continue
			}
			metricName := line[:firstSpaceIdx]
			value := line[firstSpaceIdx:]
			if err := writeMulti(dst, metricName, []byte("{"), addedLabels, []byte("}"), value); err != nil {
				return err
			}
			continue
		}

		closeBraceIdx := -1
		inQuotes := false
		escaped := false
		for i := openBraceIdx + 1; i < len(line); i++ {
			ch := line[i]
			if escaped {
				escaped = false
				continue
			}
			if inQuotes {
				if ch == '\\' {
					escaped = true
				} else if ch == '"' {
					inQuotes = false
				}
				continue
			}
			if ch == '"' {
				inQuotes = true
			} else if ch == '}' {
				closeBraceIdx = i
				break
			}
		}

		if closeBraceIdx == -1 || closeBraceIdx <= openBraceIdx || closeBraceIdx+1 >= len(line) || line[closeBraceIdx+1] != ' ' {
			if _, err := dst.Write(line); err != nil {
				return err
			}
			continue
		}

		metricName := line[:openBraceIdx]
		existingLabels := line[openBraceIdx+1 : closeBraceIdx]
		value := line[closeBraceIdx+1:]

		if len(existingLabels) > 0 {
			if err := writeMulti(dst, metricName, []byte("{"), existingLabels, []byte(","), addedLabels, []byte("}"), value); err != nil {
				return err
			}
		} else {
			if err := writeMulti(dst, metricName, []byte("{"), addedLabels, []byte("}"), value); err != nil {
				return err
			}
		}
	}

	return nil
}

# The program of scripts/release-sbom-check.sh that prints what is wrong with
# the form of an SBOM, one fault per line.
#
# bomFormat and specVersion are what the schema requires of the document, type
# and name of a component, alg and content of a hash, ref of a dependency.

def text: type == "string" and length > 0;
def fault($bad; $text): if $bad then $text else empty end;
([.metadata.component] + (.components // [])) as $all
| ($all | map(."bom-ref")) as $refs
| fault(.bomFormat != "CycloneDX"; "bomFormat is not CycloneDX"),
  fault(.specVersion != "1.7"; "specVersion is not 1.7"),
  fault(.version != 1; "version is not 1"),
  fault((.serialNumber // "" | tostring | test("^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$") | not); "serialNumber is not a UUID"),
  fault((.metadata.timestamp // "" | tostring | test("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z$") | not); "metadata.timestamp is not a time"),
  fault((.components // [] | length) == 0; "it lists no component"),
  fault($all[0].type != "application"; "metadata.component is not an application"),
  fault(any($all[1:][]; .type != "library"); "a component is not of type library"),
  fault(any($all[]; (.name | text | not) or (."bom-ref" | text | not)); "a component has no name or bom-ref"),
  fault(any($all[]; .isExternal != true and (.version | text | not)); "a component has no version"),
  fault(($refs | unique | length) != ($refs | length); "two components have one bom-ref"),
  fault(([.dependencies[]?.ref] | sort) != ($refs | sort); "the dependencies do not name every component once"),
  fault((([.dependencies[]?.dependsOn[]?] | unique) - $refs) != []; "a dependency is on a component that is not listed"),
  ($all[] | select(
		(.licenses | type) != "array" or (.licenses | length) == 0
		or any(.licenses[]; (.license.id // .license.name // .expression) | text | not))
	| "\(.name // "a component") has no licence")

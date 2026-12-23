# Resolve Cargo.lock's short package references without merging versions or sources.
{ lib }:
packages: roots:
let
  byName = builtins.groupBy (package: package.name) packages;
  qualified = package: "${package.name} ${package.version}";
  identity =
    package: qualified package + lib.optionalString (package ? source) " (${package.source})";
  resolve =
    reference:
    let
      name = builtins.head (lib.splitString " " reference);
      matches = builtins.filter (
        package:
        builtins.elem reference [
          package.name
          (qualified package)
          (identity package)
        ]
      ) (byName.${name} or [ ]);
    in
    if builtins.length matches != 1 then
      throw "expected exactly one package for '${reference}' in Cargo.lock"
    else
      let
        package = builtins.head matches;
      in
      {
        key = identity package;
        inherit package;
      };
  closure = lib.genericClosure {
    startSet = map resolve roots;
    operator = item: map resolve (item.package.dependencies or [ ]);
  };
in
map (item: item.package.name) closure

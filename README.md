# Prerequisites

## Resources

- Logging
- VTAP
- Instances
- Namespace Tags
- Container Registry
- NLB
- Capture Filter
- FUNCTIONS!!
- EVENTS!!

## Policies and Groups

### Dynamic Groups

A Dynamic Group for OCI Functions

`ALL {resource.type = 'fnfunc', resource.compartment.id ='<COMPARTMENT OCID>'}`

### Policies

1. Function Family

`Allow group <GROUP> to manage functions-family in compartment <COMAPARTMENT>`


2. Repo

`Allow group <GROUP> to manage repos in compartment <COMPARTMENT>`

3. Allowing DG to interact with OCI Resources

```
Allow dynamic-group <DG NAME>  to manage vtaps in compartment <COMPARTMENT>
Allow dynamic-group <DG NAME> to read vnics in compartment <COMPARTMENT>
Allow dynamic-group <DG NAME> to read instances in compartment <COMPARTMENT>
Allow dynamic-group <DG NAME>  to use network-load-balancers in compartment <COMPARTMENT>
```


# Code Itself

The code asks for NLB, Compartment, Capture Filter OCIDs



# Deploying

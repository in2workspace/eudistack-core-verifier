package es.in2.vcverifier.verifier.domain.model;

import es.in2.vcverifier.shared.domain.model.AssuranceLevel;

import java.util.List;
import java.util.Objects;

public sealed interface CertificateTrust {

    record Trusted(AssuranceLevel level, List<String> amr, CertificateKind kind) implements CertificateTrust {

        public Trusted {
            Objects.requireNonNull(level, "level");
            Objects.requireNonNull(kind, "kind");
            amr = List.copyOf(amr);
        }

        public Trusted(AssuranceLevel level, List<String> amr) {
            this(level, amr, CertificateKind.PERSONAL);
        }

        public Trusted withKind(CertificateKind newKind) {
            return new Trusted(level, amr, newKind);
        }
    }

    record Rejected(CertificateLoginReason reason) implements CertificateTrust {

        public Rejected {
            Objects.requireNonNull(reason, "reason");
        }
    }
}

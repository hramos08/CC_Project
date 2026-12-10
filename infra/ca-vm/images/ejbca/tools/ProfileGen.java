// Writes the certificate profiles and the end entity profile of the scenario in
// the XML format read by `ejbca.sh ca importprofiles`.
//
//   java -cp /opt/cc/tools:/opt/keyfactor/ejbca/dist/ejbca-ejb-cli/lib/* ProfileGen <outdir> <issuingCaId>
//   java -cp ... ProfileGen subca <outdir> <rootCaId>     profile of the Issuing CA certificate

import java.beans.XMLEncoder;
import java.io.File;
import java.io.FileOutputStream;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

import org.cesecore.certificates.certificateprofile.CertificateProfile;
import org.cesecore.certificates.certificateprofile.CertificateProfileConstants;
import org.ejbca.core.model.ra.raadmin.EndEntityProfile;

public class ProfileGen {

    static final int SERVER_ID = 900001;
    static final int CLIENT_ID = 900002;
    static final int SUBCA_ID = 900003;
    static final int SERVICES_EE_ID = 900101;

    static final String EKU_SERVER_AUTH = "1.3.6.1.5.5.7.3.1";
    static final String EKU_CLIENT_AUTH = "1.3.6.1.5.5.7.3.2";

    /** TLS end entity profile: ECDSA P-384 only, 1 year, digitalSignature, CDP + AIA (OCSP, CA issuer). */
    static CertificateProfile tls(int caId, String eku) throws Exception {
        CertificateProfile p = new CertificateProfile(CertificateProfileConstants.CERTPROFILE_FIXED_SERVER);
        p.setEncodedValidity("1y");
        p.setAllowValidityOverride(false);
        p.setAvailableKeyAlgorithms(new String[] { "ECDSA" });
        p.setAvailableEcCurves(new String[] { "secp384r1" });
        p.setAvailableBitLengths(new int[] { 384 });

        boolean[] ku = new boolean[9];
        ku[0] = true;                       // digitalSignature (ECDHE/ECDSA: no keyEncipherment)
        p.setKeyUsage(ku);
        p.setKeyUsageCritical(true);

        p.setUseExtendedKeyUsage(true);
        p.setExtendedKeyUsageCritical(false);
        p.setExtendedKeyUsageOids(new ArrayList<>(List.of(eku)));

        p.setUseSubjectAlternativeName(true);

        p.setUseCRLDistributionPoint(true);       // CDP extension, URL taken from the CA
        p.setUseDefaultCRLDistributionPoint(true);
        p.setUseAuthorityInformationAccess(true); // AIA: OCSP responder + CA issuer, URLs from the CA
        p.setUseDefaultOCSPServiceLocator(true);
        p.setUseDefaultCAIssuer(true);

        p.setAvailableCAs(new ArrayList<>(List.of(caId)));
        return p;
    }

    /**
     * Issuing CA certificate, signed by the CC Root CA (both in EJBCA): ECDSA P-384,
     * 5 years, pathlen 0 (cannot create further sub-CAs), keyCertSign + cRLSign
     * (+ digitalSignature for OCSP responses), CDP = the root CRL (URL taken from the root CA).
     */
    static CertificateProfile subCa(int rootId) throws Exception {
        CertificateProfile p = new CertificateProfile(CertificateProfileConstants.CERTPROFILE_FIXED_SUBCA);
        p.setEncodedValidity("5y");
        p.setAllowValidityOverride(true);       // `ca init -v` gives the exact validity
        p.setAvailableKeyAlgorithms(new String[] { "ECDSA" });
        p.setAvailableEcCurves(new String[] { "secp384r1" });
        p.setAvailableBitLengths(new int[] { 384 });

        p.setUsePathLengthConstraint(true);
        p.setPathLengthConstraint(0);

        boolean[] ku = new boolean[9];
        ku[0] = true;                       // digitalSignature
        ku[5] = true;                       // keyCertSign
        ku[6] = true;                       // cRLSign
        p.setKeyUsage(ku);
        p.setKeyUsageCritical(true);

        p.setUseCRLDistributionPoint(true);       // CDP = defaultCRLDistPoint of the root
        p.setUseDefaultCRLDistributionPoint(true);

        p.setAvailableCAs(new ArrayList<>(List.of(rootId)));
        return p;
    }

    static void write(File dir, String prefix, String name, int id, Object data) throws Exception {
        File f = new File(dir, prefix + URLEncoder.encode(name, StandardCharsets.UTF_8) + "-" + id + ".xml");
        try (XMLEncoder enc = new XMLEncoder(new FileOutputStream(f))) {
            enc.writeObject(data);
        }
        System.out.println("wrote " + f);
    }

    // Note: java.beans.XMLEncoder cannot serialise immutable collections
    // (List.of), so every list given to the profiles is an ArrayList.

    public static void main(String[] args) throws Exception {
        if (args.length == 3 && args[0].equals("subca")) {
            File out = new File(args[1]);
            out.mkdirs();
            write(out, "certprofile_", "CC-SubCA", SUBCA_ID, subCa(Integer.parseInt(args[2])).saveData());
            return;
        }
        if (args.length != 2) {
            System.err.println("usage: ProfileGen <outdir> <issuingCaId> | ProfileGen subca <outdir> <rootCaId>");
            System.exit(2);
        }
        File out = new File(args[0]);
        out.mkdirs();
        int caId = Integer.parseInt(args[1]);

        write(out, "certprofile_", "CC-TLS-Server", SERVER_ID, tls(caId, EKU_SERVER_AUTH).saveData());
        write(out, "certprofile_", "CC-TLS-Client", CLIENT_ID, tls(caId, EKU_CLIENT_AUTH).saveData());

        // End entity profile for the services: CN, O, C + DNS names / IP in the SAN.
        EndEntityProfile ee = new EndEntityProfile();
        ee.addField("ORGANIZATION");
        ee.addField("COUNTRY");
        for (int i = 0; i < 4; i++) ee.addField("DNSNAME");
        ee.addField("IPADDRESS");
        ee.setAvailableCAs(new ArrayList<>(List.of(caId)));
        ee.setDefaultCA(caId);
        ee.setAvailableCertificateProfileIds(new ArrayList<>(List.of(SERVER_ID, CLIENT_ID)));
        ee.setDefaultCertificateProfile(SERVER_ID);
        write(out, "entityprofile_", "CC-Services", SERVICES_EE_ID, ee.saveData());
    }
}
